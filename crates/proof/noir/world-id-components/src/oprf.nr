// OPRF Query and OPRF Nullifier (WIP-100 §6.4, §6.5), on TACEO `oprf-nr` v2.0.0, extracted from code
// Least Authority audited in Jan 2026 (see the audits folder of that repository).
use super::constants::{DS_DLOG, DS_NULLIFIER, DS_QUERY};
use babyjubjub::{BabyJubJubPoint, BabyJubJubPointInSubgroup, BabyJubJubScalarFieldElement};
use babyjubjub::hash_to_curve::encode;
use oprf::{
    dlog::verify_dlog_equality,
    oprf_output::{generate_output, verify_unblinding_of_response},
};
use poseidon2::bn254::permutation;

/// The output of [`blinded_query`]. Only `blinded_query` builds it, so [`nullifier`] always gets
/// the query and the bits of a `beta` that were checked there.
pub struct BlindedQuery {
    query: Field,
    q: BabyJubJubPointInSubgroup,
    beta_bits: [bool; 251],
}

impl BlindedQuery {
    /// The blinded query point `q = beta · EncodeToCurve(query)`, as `[x, y]`.
    pub fn q(self) -> [Field; 2] {
        [self.q.x(), self.q.y()]
    }
}

/// The OPRF query digest `H_4(DS_QUERY; leaf_index, rp_id, action)`.
pub fn query_digest(leaf_index: Field, rp_id: Field, action: Field) -> Field {
    permutation::t4([DS_QUERY, leaf_index, rp_id, action])[1]
}

/// OPRF Query: blinds `query` with `beta`, after checking `0 < beta < r`.
pub fn blinded_query(query: Field, beta: Field) -> BlindedQuery {
    assert(beta != 0, "beta must not be zero");
    let beta_bits = BabyJubJubScalarFieldElement::new(beta).to_le_bits();
    BlindedQuery { query, q: encode(query).scalar_mul_bits(beta_bits), beta_bits }
}

/// OPRF Nullifier: checks the unblinding of `oprf_response` and the OPRF node's DLogEq proof
/// `(dlog_e, dlog_s)` for `oprf_pk`, and returns the nullifier.
pub fn nullifier(
    blinded: BlindedQuery,
    oprf_pk: [Field; 2],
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
        BabyJubJubPointInSubgroup::new(oprf_pk[0], oprf_pk[1]),
        blinded.q,
        reblinded,
        DS_DLOG,
    );

    generate_output(blinded.query, response, DS_NULLIFIER)
}

mod tests {
    use super::{blinded_query, BlindedQuery, nullifier, query_digest};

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
    global OPRF_PK: [Field; 2] = [
        13110737332748686957213227532372331804841484462026817228789345888724719252100,
        11316413608138461200472475322997510655221648250692048780718147382621096522287,
    ];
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
        blinded_query(QUERY, BETA)
    }

    fn nullifier_of(
        blinded: BlindedQuery,
        oprf_pk: [Field; 2],
        dlog_e: Field,
        dlog_s: Field,
        response: [Field; 2],
        response_blinded: [Field; 2],
    ) -> Field {
        nullifier(blinded, oprf_pk, dlog_e, dlog_s, response, response_blinded)
    }

    #[test]
    fn test_query_digest_vector() {
        assert_eq(query_digest(LEAF_INDEX, RP_ID, ACTION), QUERY);
    }

    #[test]
    fn test_query_digest_binds_the_input_order() {
        assert(query_digest(LEAF_INDEX, ACTION, RP_ID) != QUERY);
    }

    #[test]
    fn test_blinded_query_vector() {
        assert_eq(fixture().q(), Q);
    }

    #[test]
    fn test_nullifier_vector() {
        let n = nullifier_of(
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
    fn test_blinded_query_matches_circom() {
        let blinded = blinded_query(
            387242419257851558984914892096106188402994395767663340643461644969954908901,
            1219447978145766874721695300216900264892278162307712369438981445355514609028,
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
        let blinded = blinded_query(
            16778459034791831994680912315190773394547154204120376000937183272785502542361,
            2387462819376525223098422965806766751285565755980265072594901385662518965922,
        );
        let n = nullifier_of(
            blinded,
            [
                16048296497646113681290127133582586009660277510307938775951186660467382774945,
                13451097916688865791218925679662796109386737920791997438101375513111619197164,
            ],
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
    fn test_blinded_query_rejects_zero_beta() {
        let _ = blinded_query(QUERY, 0);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_blinded_query_rejects_beta_equal_to_r() {
        let _ = blinded_query(QUERY, FR);
    }

    /// `beta + r` blinds to the same point, so accepting it would make `beta` non-canonical.
    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_blinded_query_rejects_non_canonical_beta() {
        let _ = blinded_query(QUERY, BETA + FR);
    }

    #[test]
    fn test_blinded_query_accepts_beta_r_minus_one() {
        let _ = blinded_query(QUERY, FR - 1);
    }

    // SECTION: unblinding

    #[test(should_fail_with = "oprf_response_blinded must equal beta * oprf_response")]
    fn test_nullifier_rejects_a_wrong_blinded_response() {
        let mut blinded_response = RESPONSE_BLINDED;
        blinded_response[0] += 1;
        let _ = nullifier_of(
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
        let _ = nullifier_of(
            blinded_query(QUERY, BETA + 1),
            OPRF_PK,
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not on the BabyJubJub curve")]
    fn test_nullifier_rejects_an_off_curve_response() {
        let _ = nullifier_of(fixture(), OPRF_PK, DLOG_E, DLOG_S, [1, 1], RESPONSE_BLINDED);
    }

    /// `(0, -1)` has order 2: a response with a small-order part would unblind ambiguously.
    #[test(should_fail_with = "OPRF response must be in prime order subgroup")]
    fn test_nullifier_rejects_a_small_order_response() {
        let _ = nullifier_of(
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
        let _ = nullifier_of(fixture(), OPRF_PK, DLOG_E, DLOG_S, [0, 1], [0, 1]);
    }

    // SECTION: DLogEq proof

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_a_wrong_challenge() {
        let _ = nullifier_of(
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
        let _ = nullifier_of(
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
        let _ = nullifier_of(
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
        let other = blinded_query(QUERY + 1, BETA);
        let _ = nullifier_of(other, OPRF_PK, DLOG_E, DLOG_S, RESPONSE, RESPONSE_BLINDED);
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_nullifier_rejects_another_oprf_pk() {
        let _ = nullifier_of(
            fixture(),
            [0 - OPRF_PK[0], OPRF_PK[1]],
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not on the BabyJubJub curve")]
    fn test_nullifier_rejects_an_off_curve_oprf_pk() {
        let _ = nullifier_of(
            fixture(),
            [1, 1],
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point is not in the correct subgroup")]
    fn test_nullifier_rejects_a_small_order_oprf_pk() {
        let _ = nullifier_of(
            fixture(),
            [0, -1],
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }

    #[test(should_fail_with = "Point a must not be identity")]
    fn test_nullifier_rejects_an_identity_oprf_pk() {
        let _ = nullifier_of(
            fixture(),
            [0, 1],
            DLOG_E,
            DLOG_S,
            RESPONSE,
            RESPONSE_BLINDED,
        );
    }
}
