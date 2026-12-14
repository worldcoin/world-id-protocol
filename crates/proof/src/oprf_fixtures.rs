//! Fixtures for the Noir OPRF circuits, cross-checked against the circom circuits they port.
//!
//! Regenerate the `Prover.toml` files with `UPDATE_PROVER_TOML=1 cargo test -p world-id-proof oprf`.

use std::{collections::BTreeMap, env, fs, path::PathBuf, str::FromStr as _};

use ark_babyjubjub::{EdwardsAffine, Fq, Fr};
use ark_ec::{AffineRepr as _, CurveGroup as _};
use ark_ff::{BigInteger as _, PrimeField as _};
use eddsa_babyjubjub::EdDSAPrivateKey;
use provekit_common::{InputMap, InputValue};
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
    NoirCircuitInput as _,
    circuit_inputs::{
        NoirNullifierProofCircuitInput, NullifierProofCircuitInput, QueryProofCircuitInput,
    },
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

/// [`Q`] as a point.
pub(crate) fn pinned_q() -> EdwardsAffine {
    let [x, y] = Q.map(|coordinate| Fq::from_str(coordinate).expect("decimal coordinate"));
    EdwardsAffine::new(x, y)
}

/// The OPRF Query Proof input, with the WIP-100 A1.10 OPRF Query vector's `rp_id`, `action` and
/// `beta`.
pub(crate) fn oprf_query_fixture() -> QueryProofCircuitInput<TREE_DEPTH> {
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

/// The `groth16_public_inputs` or `provekit_public_inputs` of the nullifier fixture with a
/// session. The adapter contract's tests read the same file.
pub(crate) fn statement_public_inputs(list: &str) -> Vec<String> {
    let path = workspace_path("contracts/test/core/fixtures/oprf_nullifier_public_inputs.json");
    let json = fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
    let mut fixture: BTreeMap<String, Vec<String>> =
        serde_json::from_str(&json).expect("the statement fixture parses");
    fixture.remove(list).expect("the fixture has the list")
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
    fn of_witness(account: &InputValue) -> Self {
        let account = members(account);
        Self {
            pk_index: decimal_of(&account["pk_index"]),
            leaf_index: decimal_of(&account["leaf_index"]),
            siblings: decimals_of(&account["siblings"]),
            sig: signature_of(&account["sig"]),
            user_pk: elements(&account["user_pk"])
                .iter()
                .map(public_key_of)
                .collect(),
        }
    }
}

fn public_key_of(key: &InputValue) -> PublicKey {
    let key = members(key);
    PublicKey {
        x: decimal_of(&key["x"]),
        y: decimal_of(&key["y"]),
    }
}

fn signature_of(signature: &InputValue) -> Signature {
    let signature = members(signature);
    Signature {
        s: decimal_of(&signature["s"]),
        r: decimals_of(&signature["r"]),
    }
}

fn decimal_of(value: &InputValue) -> String {
    match value {
        InputValue::Field(element) => decimal(element.into_repr()),
        _ => panic!("expected a field element"),
    }
}

fn decimals_of(value: &InputValue) -> Vec<String> {
    elements(value).iter().map(decimal_of).collect()
}

fn elements(value: &InputValue) -> &[InputValue] {
    match value {
        InputValue::Vec(elements) => elements,
        _ => panic!("expected an array"),
    }
}

fn members(value: &InputValue) -> &BTreeMap<String, InputValue> {
    match value {
        InputValue::Struct(members) => members,
        _ => panic!("expected a struct"),
    }
}

/// Checks the rendered `Prover.toml` holds exactly the inputs of `witness`, so none is left out.
fn assert_renders_every_input(witness: &InputMap, rendered: &str) {
    fn toml_of(value: &InputValue) -> toml::Value {
        match value {
            InputValue::Field(_) => toml::Value::String(decimal_of(value)),
            InputValue::Vec(elements) => toml::Value::Array(elements.iter().map(toml_of).collect()),
            InputValue::Struct(members) => toml::Value::Table(
                members
                    .iter()
                    .map(|(name, member)| (name.clone(), toml_of(member)))
                    .collect(),
            ),
            _ => panic!("unexpected input value"),
        }
    }
    let expected: toml::Table = witness
        .iter()
        .map(|(name, value)| (name.clone(), toml_of(value)))
        .collect();
    let parsed: toml::Table = toml::from_str(rendered).expect("rendered TOML parses");
    assert_eq!(parsed, expected);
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

    fn render(witness: &InputMap) -> String {
        let public = PublicInputs {
            merkle_root: decimal_of(&witness["merkle_root"]),
            rp_id: decimal_of(&witness["rp_id"]),
            action: decimal_of(&witness["action"]),
            nonce: decimal_of(&witness["nonce"]),
        };
        let private = PrivateInputs {
            beta: decimal_of(&witness["beta"]),
            account: AccountInputs::of_witness(&witness["account"]),
        };
        let rendered = format!(
            "{HEADER}{}
# Private inputs
{}",
            toml::to_string_pretty(&public).expect("fixture serializes to TOML"),
            toml::to_string_pretty(&private).expect("fixture serializes to TOML")
        );
        assert_renders_every_input(witness, &rendered);
        rendered
    }

    #[test]
    fn prover_toml_matches_the_fixture() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("noir/oprf-query-proof/Prover.toml");
        let witness = oprf_query_fixture()
            .into_witness()
            .expect("fixture encodes");
        check_prover_toml(&path, &render(&witness));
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

/// [`NULLIFIER`] as a field element.
pub(crate) fn pinned_nullifier() -> FieldElement {
    Fq::from_str(NULLIFIER).expect("decimal nullifier").into()
}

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

/// The Noir Nullifier Proof input: [`oprf_nullifier_fixture`] with the Credential's raw claims.
pub(crate) fn oprf_noir_nullifier_fixture(
    with_session: bool,
) -> NoirNullifierProofCircuitInput<TREE_DEPTH> {
    let mut claims = [FieldElement::ZERO; Credential::MAX_CLAIMS];
    for (slot, claim) in claims.iter_mut().zip(CLAIMS) {
        *slot = claim.into();
    }
    NoirNullifierProofCircuitInput {
        circuit_input: oprf_nullifier_fixture(with_session),
        claims,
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
        oprf_response: Vec<String>,
        id_commitment_r: String,
        cred_pk: PublicKey,
        account: AccountInputs,
        credential: CredentialInputs,
    }

    fn render(witness: &InputMap) -> String {
        let credential = members(&witness["credential"]);
        let prover_toml = ProverToml {
            issuer_schema_id: decimal_of(&witness["issuer_schema_id"]),
            current_timestamp: decimal_of(&witness["current_timestamp"]),
            cred_genesis_issued_at_min: decimal_of(&witness["cred_genesis_issued_at_min"]),
            merkle_root: decimal_of(&witness["merkle_root"]),
            rp_id: decimal_of(&witness["rp_id"]),
            action: decimal_of(&witness["action"]),
            oprf_pk: decimals_of(&witness["oprf_pk"]),
            signal_hash: decimal_of(&witness["signal_hash"]),
            nonce: decimal_of(&witness["nonce"]),
            id_commitment: decimal_of(&witness["id_commitment"]),
            issuer_version: decimal_of(&witness["issuer_version"]),
            beta: decimal_of(&witness["beta"]),
            dlog_e: decimal_of(&witness["dlog_e"]),
            dlog_s: decimal_of(&witness["dlog_s"]),
            oprf_response: decimals_of(&witness["oprf_response"]),
            id_commitment_r: decimal_of(&witness["id_commitment_r"]),
            cred_pk: public_key_of(&witness["cred_pk"]),
            account: AccountInputs::of_witness(&witness["account"]),
            credential: CredentialInputs {
                claims: decimals_of(&credential["claims"]),
                associated_data_hash: decimal_of(&credential["associated_data_hash"]),
                genesis_issued_at: decimal_of(&credential["genesis_issued_at"]),
                expires_at: decimal_of(&credential["expires_at"]),
                sub_blinding_factor: decimal_of(&credential["sub_blinding_factor"]),
                id: decimal_of(&credential["id"]),
                sig: signature_of(&credential["sig"]),
            },
        };
        let rendered = format!(
            "{HEADER}{}",
            toml::to_string_pretty(&prover_toml).expect("fixture serializes to TOML")
        );
        assert_renders_every_input(witness, &rendered);
        rendered
    }

    #[test]
    fn prover_toml_matches_the_fixture() {
        let path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("noir/oprf-nullifier-proof/Prover.toml");
        let witness = oprf_noir_nullifier_fixture(true)
            .into_witness()
            .expect("fixture encodes");
        check_prover_toml(&path, &render(&witness));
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
            if with_session {
                let public_inputs: Vec<String> = public_inputs
                    .into_iter()
                    .map(|input| FieldElement::from(input).to_string())
                    .collect();
                assert_eq!(
                    public_inputs,
                    statement_public_inputs("groth16_public_inputs")
                );
            }
        }
    }
}
