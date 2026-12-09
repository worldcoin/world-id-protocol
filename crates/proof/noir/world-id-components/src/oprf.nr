// OPRF Query and OPRF Nullifier (WIP-100 §6.4, §6.5), on TACEO `oprf-nr` v2.0.0, extracted from code
// Least Authority audited in Jan 2026 (see the audits folder of that repository).
use super::{constants::{DS_DLOG, DS_NULLIFIER, DS_QUERY}, types::PublicKey};
use babyjubjub::{BabyJubJubPoint, BabyJubJubPointInSubgroup, BabyJubJubScalarFieldElement};
use babyjubjub::hash_to_curve::encode;
use oprf::{
    dlog::verify_dlog_equality,
    oprf_output::{generate_output, verify_unblinding_of_response},
};
use poseidon2::bn254::permutation;

/// The output of [`query`]. Only `query` builds it, so the `query` a circuit authenticates and
/// [`nullifier`] uses is always the digest of its inputs, and `beta` is always checked.
pub struct BlindedQuery {
    query: Field,
    q: BabyJubJubPointInSubgroup,
    beta_bits: [bool; 251],
}

impl BlindedQuery {
    /// The query `H_4(DS_QUERY; leaf_index, rp_id, action)`, the `message` of World ID
    /// Authentication in the Query and Uniqueness Proofs.
    pub fn query(self) -> Field {
        self.query
    }

    /// The blinded query point `q = beta · EncodeToCurve(query)`, as `[x, y]`.
    pub fn q(self) -> [Field; 2] {
        [self.q.x(), self.q.y()]
    }
}

/// OPRF Query: computes the query of `leaf_index` for `rp_id` and `action`, and blinds it with
/// `beta`, after checking `0 < beta < r`.
pub fn query(leaf_index: Field, rp_id: Field, action: Field, beta: Field) -> BlindedQuery {
    let query = permutation::t4([DS_QUERY, leaf_index, rp_id, action])[1];
    assert(beta != 0, "beta must not be zero");
    let beta_bits = BabyJubJubScalarFieldElement::new(beta).to_le_bits();
    BlindedQuery { query, q: encode(query).scalar_mul_bits(beta_bits), beta_bits }
}

/// OPRF Nullifier: checks the unblinding of `oprf_response` and the OPRF node's DLogEq proof
/// `(dlog_e, dlog_s)` for `oprf_pk`, and returns the nullifier.
pub fn nullifier(
    blinded: BlindedQuery,
    oprf_pk: PublicKey,
    dlog_e: Field,
    dlog_s: Field,
    oprf_response: [Field; 2],
    oprf_response_blinded: [Field; 2],
) -> Field {
    // Checks `oprf_response` is on the curve and in the prime-order subgroup.
    let response = BabyJubJubPoint::new(oprf_response[0], oprf_response[1]);
    let reblinded = verify_unblinding_of_response(response, blinded.beta_bits);
    assert(
        (reblinded.x() == oprf_response_blinded[0]) & (reblinded.y() == oprf_response_blinded[1]),
        "oprf_response_blinded must equal beta * oprf_response",
    );

    // Checks `oprf_pk` itself, although WIP-100 §3.6.3 lets the verifier do it for a public key.
    verify_dlog_equality(
        dlog_e,
        dlog_s,
        BabyJubJubPointInSubgroup::new(oprf_pk.x, oprf_pk.y),
        blinded.q,
        reblinded,
        DS_DLOG,
    );

    generate_output(blinded.query, response, DS_NULLIFIER)
}

mod tests {
    use crate::types::PublicKey;
    use super::{BlindedQuery, nullifier, query};
    use babyjubjub::{BabyJubJubPointInSubgroup, BabyJubJubScalarFieldElement};

    /// The BabyJubJub scalar field order `r`.
    global FR: Field = 2736030358979909402780800718157159386076813972158567259200215660948447373041;

    // SECTION: WIP-100 Appendix A1.10, computed with `world-id-primitives` and `taceo-oprf`

    global LEAF_INDEX: Field = 1;
    global RP_ID: Field = 42;
    global ACTION: Field = 7;
    global BETA: Field = 13579;
    global QUERY: Field =
        12710972464052240708682571449401217587548969263005160176618056308426763293295;
    global Q: [Field; 2] = [
        9398819762070482191870554596414498458110191062118718631367162453724450999461,
        16453718935463093812451056243162285861721337346981802768271322424487338916525,
    ];
    global OPRF_PK: PublicKey = PublicKey {
        x: 13110737332748686957213227532372331804841484462026817228789345888724719252100,
        y: 11316413608138461200472475322997510655221648250692048780718147382621096522287,
    };
    global RESPONSE_BLINDED: [Field; 2] = [
        13283055214181938479830361680378634993300536193185484420066380753590137411667,
        2013811462829014807734467315499294175959442065489490862321598504356040874926,
    ];
    global RESPONSE: [Field; 2] = [
        15199309191505325068025359431056482424429458783834133776029717814690846384376,
        392086786055219379653052507096045466780790125337493060113784070011421509187,
    ];
    global DLOG_E: Field =
        16212122763773334922126566364608123138869788992352237649940814320919590710636;
    global DLOG_S: Field =
        846143062934724822141655943647606819193856756507782358959398855503352421571;
    global NULLIFIER: Field =
        382023449302451689820058732184955704061094725219916843543873533324687804555;

    fn fixture() -> BlindedQuery {
        query(LEAF_INDEX, RP_ID, ACTION, BETA)
    }

    #[test]
    fn test_query_digest_vector() {
        assert_eq(fixture().query(), QUERY);
    }

    #[test]
    fn test_query_digest_binds_the_input_order() {
        assert(query(LEAF_INDEX, ACTION, RP_ID, BETA).query() != QUERY);
    }

    #[test]
    fn test_query_vector() {
        assert_eq(fixture().q(), Q);
    }

    #[test]
    fn test_nullifier_vector() {
        let n = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
        assert_eq(n, NULLIFIER);
    }

    // SECTION: circom test vectors (`oprf_query.test.js`, `oprf_nullifier.test.js`)

    #[test]
    fn test_query_matches_circom() {
        let blinded = query(
            0,
            148500211659041461394599242357030289810,
            15574411524701554947159716967598594376617389345302089033983599196736786897550,
            1219447978145766874721695300216900264892278162307712369438981445355514609028,
        );
        assert_eq(
            blinded.query(),
            387242419257851558984914892096106188402994395767663340643461644969954908901,
        );
        assert_eq(
            blinded.q(),
            [
                9674018812144873985515234638873635008708834681175738612597888298086191498827,
                18818965079786157878748649151755578492493325229415754584538271947197071123195,
            ],
        );
    }

    #[test]
    fn test_nullifier_matches_circom() {
        let blinded = query(
            1,
            950325648507560155068233096743093215539447660945,
            84721944028150696728472418813119358007006361082259892623669024918011698311,
            2387462819376525223098422965806766751285565755980265072594901385662518965922,
        );
        assert_eq(
            blinded.query(),
            16778459034791831994680912315190773394547154204120376000937183272785502542361,
        );
        let n = nullifier(
            blinded,
            PublicKey {
                x: 16048296497646113681290127133582586009660277510307938775951186660467382774945,
                y: 13451097916688865791218925679662796109386737920791997438101375513111619197164,
            },
            5609293693019386176508931649877337091590878173635241438306548223920379307458,
            1167493435914595771361530871033173621661932035514996719837354510862251986174,
            [
                11771927497930831763844779626723106344742708040976110136703486119568919340013,
                19299702061490581533153169629464406607119112637706400365988657399831357218309,
            ],
            [
                6882462243439192795495492197995100450516328082301652413647059141168822449465,
                11410248488379662098266045802345135482683496756414401793793460258484335221028,
            ],
        );
        assert_eq(n, 21342856517406476000190785734870568200315738457615815351702849709270076362125);
    }

    // SECTION: beta

    #[test(should_fail_with = "beta must not be zero")]
    fn test_query_rejects_zero_beta() {
        let _ = query(LEAF_INDEX, RP_ID, ACTION, 0);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_query_rejects_beta_equal_to_r() {
        let _ = query(LEAF_INDEX, RP_ID, ACTION, FR);
    }

    /// `beta + r` blinds to the same point, so accepting it would make `beta` non-canonical.
    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_query_rejects_non_canonical_beta() {
        let _ = query(LEAF_INDEX, RP_ID, ACTION, BETA + FR);
    }

    #[test]
    fn test_query_accepts_beta_r_minus_one() {
        let _ = query(LEAF_INDEX, RP_ID, ACTION, FR - 1);
    }

    // SECTION: unblinding

    #[test(should_fail_with = "oprf_response_blinded must equal beta * oprf_response")]
    fn test_nullifier_rejects_a_wrong_blinded_response() {
        let mut blinded_response = RESPONSE_BLINDED;
        blinded_response[0] += 1;
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            RESPONSE,
            blinded_response,
        );
    }

    /// A response for another `beta` does not unblind to the node's evaluation.
    #[test(should_fail_with = "oprf_response_blinded must equal beta * oprf_response")]
    fn test_nullifier_rejects_a_query_blinded_with_another_beta() {
        let _ = nullifier(
            query(LEAF_INDEX, RP_ID, ACTION, BETA + 1),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not on the BabyJubJub curve")]
    fn test_nullifier_rejects_an_off_curve_response() {
        let _ = nullifier(fixture(), OPRF_PK, DLOG_E, DLOG_S, [1, 1], RESPONSE_BLINDED);
    }

    /// `(0, -1)` has order 2: a response with a small-order part would unblind ambiguously.
    #[test(should_fail_with = "OPRF response must be in prime order subgroup")]
    fn test_nullifier_rejects_a_small_order_response() {
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            [0, -1],
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point c must not be identity")]
    fn test_nullifier_rejects_an_identity_response() {
        let _ = nullifier(fixture(), OPRF_PK, DLOG_E, DLOG_S, [0, 1], [0, 1]);
    }

    // SECTION: DLogEq proof

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_a_wrong_challenge() {
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E + 1,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_a_wrong_response_scalar() {
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S + 1,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_nullifier_rejects_a_non_canonical_response_scalar() {
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S + FR,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    /// The proof binds the blinded query: it does not verify for another query.
    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_another_query() {
        let other = query(LEAF_INDEX + 1, RP_ID, ACTION, BETA);
        let _ = nullifier(other, OPRF_PK, DLOG_E, DLOG_S, RESPONSE, RESPONSE_BLINDED);
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_another_oprf_pk() {
        let _ = nullifier(
            fixture(),
            PublicKey { x: 0 - OPRF_PK.x, y: OPRF_PK.y },
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not on the BabyJubJub curve")]
    fn test_nullifier_rejects_an_off_curve_oprf_pk() {
        let _ = nullifier(
            fixture(),
            PublicKey { x: 1, y: 1 },
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not in the correct subgroup")]
    fn test_nullifier_rejects_a_small_order_oprf_pk() {
        let _ = nullifier(
            fixture(),
            PublicKey { x: 0, y: -1 },
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point a must not be identity")]
    fn test_nullifier_rejects_an_identity_oprf_pk() {
        let _ = nullifier(
            fixture(),
            PublicKey { x: 0, y: 1 },
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    // SECTION: edge cases

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_query_rejects_beta_minus_one() {
        let _ = query(LEAF_INDEX, RP_ID, ACTION, 0 - 1);
    }

    #[test(should_fail_with = "oprf_response_blinded must equal beta * oprf_response")]
    fn test_nullifier_rejects_a_wrong_blinded_response_y() {
        let mut blinded_response = RESPONSE_BLINDED;
        blinded_response[1] += 1;
        let _ = nullifier(
            fixture(),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            RESPONSE,
            blinded_response,
        );
    }

    /// `response + T = (-x, -y)` for the order-2 point `T = (0, -1)`, and an even `beta` maps both
    /// to the same point: only the subgroup check stops this second nullifier for one query.
    #[test(should_fail_with = "OPRF response must be in prime order subgroup")]
    fn test_nullifier_rejects_a_response_shifted_by_the_order_2_point() {
        let beta = 2 * BETA;
        let bits = BabyJubJubScalarFieldElement::new(beta).to_le_bits();
        let blinded_response =
            BabyJubJubPointInSubgroup::new(RESPONSE[0], RESPONSE[1]).scalar_mul_bits(bits);
        let _ = nullifier(
            query(LEAF_INDEX, RP_ID, ACTION, beta),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            [0 - RESPONSE[0], 0 - RESPONSE[1]],
            [blinded_response.x(), blinded_response.y()],
        );
    }

    /// WIP-100 §3.6.3 check 4: `e = s = 0` makes both commitments the identity.
    #[test(should_fail_with = "Computed points cannot be identity")]
    fn test_nullifier_rejects_a_degenerate_proof() {
        let _ = nullifier(fixture(), OPRF_PK, 0, 0, RESPONSE, RESPONSE_BLINDED);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_nullifier_rejects_a_response_scalar_equal_to_r() {
        let _ = nullifier(fixture(), OPRF_PK, DLOG_E, FR, RESPONSE, RESPONSE_BLINDED);
    }

    /// `oprf_pk + T` for the order-2 point `T` is on the curve but not in the subgroup.
    #[test(should_fail_with = "Point is not in the correct subgroup")]
    fn test_nullifier_rejects_an_oprf_pk_shifted_by_the_order_2_point() {
        let _ = nullifier(
            fixture(),
            PublicKey { x: 0 - OPRF_PK.x, y: 0 - OPRF_PK.y },
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }
}
