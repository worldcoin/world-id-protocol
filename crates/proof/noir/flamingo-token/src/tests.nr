// Known-answer vectors of WIP-201 Appendix A1. The signature is the Verifier's over the AAT vector.
use super::{digest, FlamingoTokenClaims, FlamingoTokenPublic, verify};
use world_id_components::types::{PublicKey, Signature};

global VERIFIER_KEY: PublicKey = PublicKey {
    x: 4417214393686375319944320810341694814369485096296978272105534111779387689568,
    y: 8192095922678382794800511095399932292627837066826129560890929861066610234610,
};
global SIG_WITH_AAT: Signature = Signature {
    s: 1115850833742048381224101434883621333060421240300705486418114080243529956303,
    r: [
        19781249353369853970222242805913221810274117398995879986392193003462757711732,
        15887652080466435790356836168978208541382537803995393152792281202153402447387,
    ],
};

fn public() -> FlamingoTokenPublic {
    FlamingoTokenPublic {
        verifier_key: VERIFIER_KEY,
        now: 1783446000,
        aud: 1928118,
        nonce: 42,
        has_aat: 1,
        trust_anchor_key_hash: 0x14b904063236db16ecda3a3fa9aaa42b3f605706baa2fdb25afeab8df8f252d8,
        platform: 2,
        sec_level: 1,
        sec_meta: 3,
        authenticator_meta: 10,
        min_build_version: 0,
        engine_config_hash: 0x2b49b93c935ad8a73f73791c5dd98c685131d306ec61d7903fc046a5745bd448,
    }
}

fn public_without_aat() -> FlamingoTokenPublic {
    let mut p = public();
    p.has_aat = 0;
    p.trust_anchor_key_hash = 0;
    p.platform = 0;
    p.sec_level = 0;
    p.sec_meta = 0;
    p.authenticator_meta = 0;
    p
}

fn claims() -> FlamingoTokenClaims {
    FlamingoTokenClaims {
        entry_hashes: [
            0x1877743b58ec2d5a364c1e4eb34169314ec17bfbb0f67f976b1e884e990a6f43,
            0x010cff8544f0007179c076ddb49de551bd5743797bfe05cb3b26f55c696f507b,
            0,
            0,
        ],
        // `pipeline_type` of `EXAMPLE<2>(reference#hvar,live#sha256,evidence*)`.
        pipeline_type: 0x2dc77e3bde691ddf24544527a0e85fdce394011217aee20c1bfb1405b5d5413e,
        strictness: 2,
        billing_nullifier: 0,
    }
}

#[test]
fn test_digests_match_the_wip_201_vectors() {
    assert_eq(
        digest(public(), claims()),
        0x16d8aa5fab4152e10cd0b3b5b930d87a14cd902ad119d6aa34d460eecafeab5e,
    );
    assert_eq(
        digest(public_without_aat(), claims()),
        0x2468722ee7193044142af12fc17202c3f2b8512c19a6d1864d09e9ee80e3059f,
    );
    let mut billed = claims();
    billed.billing_nullifier = 7;
    assert_eq(
        digest(public(), billed),
        0x113b75da91363cf4c73783c9e2d2185a0030df6b910151aa9dd10d50f93c0f2b,
    );
}

#[test]
fn test_verifies_the_vector_token() {
    assert_eq(
        verify(public(), claims(), SIG_WITH_AAT),
        0x16d8aa5fab4152e10cd0b3b5b930d87a14cd902ad119d6aa34d460eecafeab5e,
    );
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_billing_nullifier() {
    let mut c = claims();
    c.billing_nullifier = 1;
    let _ = verify(public(), c, SIG_WITH_AAT);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_pipeline_type() {
    let mut c = claims();
    c.pipeline_type = 1;
    let _ = verify(public(), c, SIG_WITH_AAT);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_strictness() {
    let mut c = claims();
    c.strictness = 1;
    let _ = verify(public(), c, SIG_WITH_AAT);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_min_build_version() {
    let mut p = public();
    p.min_build_version = 1;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "AAT values must be zero without an AAT")]
fn test_rejects_aat_values_without_an_aat() {
    let mut p = public_without_aat();
    p.min_build_version = 1;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "user_presence values 5 to 7 are reserved")]
fn test_rejects_a_reserved_user_presence() {
    let mut p = public();
    p.authenticator_meta = 13;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_wide_sec_meta() {
    let mut p = public();
    p.sec_meta = 16;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

// SECTION: widths are checked here, so a caller's truncating cast cannot bypass them.

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_now_beyond_32_bits() {
    let mut p = public();
    p.now += 0x100000000;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "has_aat must be 0 or 1")]
fn test_rejects_a_non_boolean_has_aat() {
    let mut p = public();
    p.has_aat = 2;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_platform_beyond_8_bits() {
    let mut p = public();
    p.platform = 0x102;
    let _ = verify(p, claims(), SIG_WITH_AAT);
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_strictness_beyond_8_bits() {
    let mut c = claims();
    c.strictness += 0x100;
    let _ = verify(public(), c, SIG_WITH_AAT);
}
