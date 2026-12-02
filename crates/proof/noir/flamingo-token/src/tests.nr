// Known-answer vectors of WIP-201 Appendix A1. The signature is the Verifier's over the AAT vector.
use super::{digest, FlamingoTokenClaims, FlamingoTokenPublic, verify};
use world_id_components::types::{PublicKey, Signature};

global VERIFIER_KEY: PublicKey = PublicKey {
    x: 4417214393686375319944320810341694814369485096296978272105534111779387689568,
    y: 8192095922678382794800511095399932292627837066826129560890929861066610234610,
};
global SIG_WITH_AAT: Signature = Signature {
    s: 2648111902805238158447248327028502902554641800209229452850692852338209642119,
    r: [
        12411358967027946645210819854383752166904754080127654871994045387391837973980,
        2455040959390621228146203272421297968629246214817050876516042225098406185078,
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
            0x24fd129204ff263484224657d234fd2eb3438b02900efdc8d1afb07a81064b03,
            0x010cff8544f0007179c076ddb49de551bd5743797bfe05cb3b26f55c696f507b,
            0,
            0,
        ],
        // `pipeline_type` of `EXAMPLE<2>(reference#,live#,evidence*)`.
        pipeline_type: 0x1ed281544d1f50f69387ef3f3d6d24f0001f0a42f8740b5f5e86a70e4b2198a8,
        strictness: 2,
        billing_nullifier: 0,
    }
}

#[test]
fn test_digests_match_the_wip_201_vectors() {
    assert_eq(
        digest(public(), claims()),
        0x1a457cda06ac313a090f570ed842e51933f4a7d30fccc4475ff68e14591de635,
    );
    assert_eq(
        digest(public_without_aat(), claims()),
        0x1457ec9b89bcc9d74903ab8da12a943bb2914aca7ed8d7efaf02ce78bd79266f,
    );
    let mut billed = claims();
    billed.billing_nullifier = 7;
    assert_eq(
        digest(public(), billed),
        0x0ecb81db4a9c148d30ec007d8f89499d0049374b9ede00920f7fded0e39ddf22,
    );
}

#[test]
fn test_verifies_the_vector_token() {
    assert_eq(
        verify(public(), claims(), SIG_WITH_AAT),
        0x1a457cda06ac313a090f570ed842e51933f4a7d30fccc4475ff68e14591de635,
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
