// The World ID OPRF Query Proof: `circom/main/OPRFQueryProof.circom` on WIP-100 components.
use world_id_components::{
    authentication, constants::MERKLE_DEPTH, oprf, types::AccountInputs, utils,
};

/// Returns the blinded query `q` of the World ID's query for `rp_id` and `action`, which an
/// Authenticator key registered under `merkle_root` signed.
fn main(
    merkle_root: pub Field,
    depth: pub Field,
    rp_id: pub Field,
    action: pub Field,
    nonce: pub Field,
    account: AccountInputs,
    beta: Field,
) -> pub [Field; 2] {
    // `depth` stays a public input for the circom interface; WIP-100 fixes it.
    assert(depth == MERKLE_DEPTH as Field, "depth must be 30");

    let blinded = oprf::query(account.leaf_index, rp_id, action, beta);
    let _ = authentication::verify(merkle_root, blinded.query(), account);

    // `nonce` is otherwise unused, as in circom's `nonce * nonce`.
    utils::pin(nonce);

    blinded.q()
}

mod tests {
    use super::main;
    use poseidon2::bn254::permutation;
    use world_id_components::{
        constants::{MERKLE_DEPTH, NUM_KEYS},
        merkle::{compute_merkle_root, key_set_commitment},
        types::{AccountInputs, PublicKey, Signature},
    };

    // The `Prover.toml` fixture, built and checked against circom by `crates/proof/src/oprf_fixtures.rs`.
    global MERKLE_ROOT: Field =
        14215929515479009984751917935014344082150835663566579083007945264825305524498;
    global DEPTH: Field = 30;
    global RP_ID: Field = 42;
    global ACTION: Field = 7;
    global NONCE: Field = 1234567890;
    global BETA: Field = 13579;
    global PK: PublicKey = PublicKey {
        x: 9230889302806843410427776577603967869139681576051679463468697945589251186930,
        y: 13340734779535463242937595182271680716556898913154048933923051173366500594068,
    };
    global SIG: Signature = Signature {
        s: 1681220675993337797148500110031322552887286413812086167700762151621902744665,
        r: [
            1405034206154060298702159531233983014459651702152112061788110491824280557831,
            19863572924979403198348818887766025464442640459653606878395801368178987548994,
        ],
    };
    /// The circom `OprfQuery(30)` output for the fixture.
    global Q: [Field; 2] = [
        9398819762070482191870554596414498458110191062118718631367162453724450999461,
        16453718935463093812451056243162285861721337346981802768271322424487338916525,
    ];

    /// The empty-subtree sibling path of leaf 1.
    fn siblings() -> [Field; MERKLE_DEPTH] {
        let mut siblings: [Field; MERKLE_DEPTH] = [0; MERKLE_DEPTH];
        for i in 1..MERKLE_DEPTH {
            let z = siblings[i - 1];
            siblings[i] = permutation::t2([z, z])[0] + z;
        }
        siblings
    }

    fn account() -> AccountInputs {
        let mut user_pk = [PublicKey { x: 0, y: 1 }; NUM_KEYS];
        user_pk[0] = PK;
        AccountInputs { user_pk, pk_index: 0, sig: SIG, leaf_index: 1, siblings: siblings() }
    }

    #[test]
    fn test_main_outputs_the_circom_q() {
        assert_eq(main(MERKLE_ROOT, DEPTH, RP_ID, ACTION, NONCE, account(), BETA), Q);
    }

    /// `nonce` is not signed, as in circom: the same signature proves under any nonce.
    #[test]
    fn test_main_accepts_any_nonce() {
        assert_eq(main(MERKLE_ROOT, DEPTH, RP_ID, ACTION, 0, account(), BETA), Q);
    }

    // SECTION: depth

    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_29() {
        let _ = main(MERKLE_ROOT, 29, RP_ID, ACTION, NONCE, account(), BETA);
    }

    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_31() {
        let _ = main(MERKLE_ROOT, 31, RP_ID, ACTION, NONCE, account(), BETA);
    }

    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_256() {
        let _ = main(MERKLE_ROOT, 256, RP_ID, ACTION, NONCE, account(), BETA);
    }

    /// `30 + 2^32` would equal 30 if `depth` were truncated to a `u32`.
    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_30_plus_2_pow_32() {
        let _ = main(
            MERKLE_ROOT,
            30 + 0x100000000,
            RP_ID,
            ACTION,
            NONCE,
            account(),
            BETA,
        );
    }

    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_minus_one() {
        let _ = main(MERKLE_ROOT, -1, RP_ID, ACTION, NONCE, account(), BETA);
    }

    // SECTION: query binding

    #[test(should_fail_with = "invalid authorization signature")]
    fn test_main_rejects_another_rp_id() {
        let _ = main(
            MERKLE_ROOT,
            DEPTH,
            RP_ID + 1,
            ACTION,
            NONCE,
            account(),
            BETA,
        );
    }

    #[test(should_fail_with = "invalid authorization signature")]
    fn test_main_rejects_another_action() {
        let _ = main(
            MERKLE_ROOT,
            DEPTH,
            RP_ID,
            ACTION + 1,
            NONCE,
            account(),
            BETA,
        );
    }

    #[test(should_fail_with = "merkle proof verification failed")]
    fn test_main_rejects_another_merkle_root() {
        let _ = main(
            MERKLE_ROOT + 1,
            DEPTH,
            RP_ID,
            ACTION,
            NONCE,
            account(),
            BETA,
        );
    }

    /// The signed query binds `leaf_index`: the fixture's signature does not verify for leaf 2,
    /// even under the root of leaf 2.
    #[test(should_fail_with = "invalid authorization signature")]
    fn test_main_rejects_another_leaf_index() {
        let mut account = account();
        account.leaf_index = 2;
        let root = compute_merkle_root(key_set_commitment(account.user_pk), 2, account.siblings);
        let _ = main(root, DEPTH, RP_ID, ACTION, NONCE, account, BETA);
    }

    #[test(should_fail_with = "leaf_index must not be zero")]
    fn test_main_rejects_leaf_index_zero() {
        let mut account = account();
        account.leaf_index = 0;
        let _ = main(MERKLE_ROOT, DEPTH, RP_ID, ACTION, NONCE, account, BETA);
    }

    #[test(should_fail_with = "Public key cannot be identity")]
    fn test_main_rejects_an_inactive_key_slot() {
        let mut account = account();
        account.pk_index = 1;
        let _ = main(MERKLE_ROOT, DEPTH, RP_ID, ACTION, NONCE, account, BETA);
    }

    // SECTION: beta

    #[test(should_fail_with = "beta must not be zero")]
    fn test_main_rejects_zero_beta() {
        let _ = main(MERKLE_ROOT, DEPTH, RP_ID, ACTION, NONCE, account(), 0);
    }

    #[test]
    fn test_main_blinds_with_beta() {
        assert(
            main(
                MERKLE_ROOT,
                DEPTH,
                RP_ID,
                ACTION,
                NONCE,
                account(),
                BETA + 1,
            )
                != Q,
        );
    }
}
