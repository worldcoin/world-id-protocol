//! Fixtures for the Noir OPRF circuits, cross-checked against the circom circuits they port.
//!
//! Regenerate the `Prover.toml` files with `UPDATE_PROVER_TOML=1 cargo test -p world-id-proof oprf`.

use std::{env, fs, path::PathBuf};

use eddsa_babyjubjub::EdDSAPrivateKey;
use serde::Serialize;
use taceo_oprf::core::oprf::{BlindingFactor, client::blind_query};
use world_id_primitives::{
    AuthenticatorPublicKeySet, FieldElement, TREE_DEPTH, authenticator::oprf_query_digest,
};
use world_id_test_utils::merkle::first_leaf_merkle_path;

use crate::{
    circuit_inputs::QueryProofCircuitInput,
    fixtures::toml_types::{PublicKey, Signature},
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
