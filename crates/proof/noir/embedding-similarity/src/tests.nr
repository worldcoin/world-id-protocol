use crate::{
    constants::{CHUNK_BYTES, CHUNK_SLOTS, MAX_HASHES_JSON_BYTES, MIN_HASHES_JSON_BYTES},
    face_binding::NUM_FACE_VALUES,
    hashes_json::{claims_hash_v1, thumbnail_digest},
    main,
    test_fixtures::{
        AUTH_SIG, AUTH_SIG_AT_EXPIRY, AUTH_SIG_BILLED, AUTH_SIG_BILLED_OTHER_LEAF,
        AUTH_SIG_BILLED_OTHER_RP, AUTH_SIG_NO_AAT, AUTH_SIG_NO_CHALLENGE, AUTH_SIG_NO_SIGNAL,
        AUTH_SIG_RP_NONCE, AUTHENTICATOR_META, BILLING_ACTION, BILLING_NULLIFIER,
        BILLING_NULLIFIER_OTHER_LEAF, BILLING_NULLIFIER_OTHER_RP, BILLING_OPRF_OUTPUT,
        CHALLENGE_HASH, CLAIM_0, CRED_ID, CRED_PK, CRED_SIG, CRED_SIG_VERSION_0,
        CREDENTIAL_IMAGE_HASH, DIGEST_OFFSET, ENGINE_CONFIG_HASH, EXPIRES_AT, EXPIRES_AT_MIN,
        FACE_ASSOCIATED_DATA_HASH, FACE_AUTH_SIG, FACE_AUTH_SIG_BILLED, FACE_AUTH_SIG_ORB_TYPE,
        FACE_AUTH_SIG_OTHER_IMAGE, FACE_CRED_SIG, FACE_SCHEMA_ID, FACE_TOKEN_SIG,
        FACE_TOKEN_SIG_BILLED, FACE_TOKEN_SIG_ORB_TYPE, FACE_TOKEN_SIG_OTHER_IMAGE, FACE_VALUES,
        FLAMINGO_VERIFIER_KEY, GENESIS_ISSUED_AT, GENESIS_ISSUED_AT_MIN, HASHES_JSON_CHUNKS,
        HASHES_JSON_LEN, ISSUER_SCHEMA_ID, ISSUER_VERSION, LEAF_INDEX, LIVE_CAPTURE_HASH,
        MERKLE_ROOT, NONCE, NONCE_SALT, NOW, PLATFORM, RP_ID, SEC_LEVEL, SEC_META, SESSION_ID,
        SESSION_ID_R, SIBLINGS, SIGNAL_HASH, STRICTNESS, SUB_BLINDING_FACTOR, TOKEN_SIG,
        TOKEN_SIG_AT_EXPIRY, TOKEN_SIG_BILLED, TOKEN_SIG_BILLED_OTHER_LEAF,
        TOKEN_SIG_BILLED_OTHER_RP, TOKEN_SIG_NO_AAT, TOKEN_SIG_NO_CHALLENGE, TOKEN_SIG_RP_NONCE,
        TRUST_ANCHOR_KEY_HASH, USER_PK,
    },
    types::{FlamingoTokenInputs, HashesJsonInputs, PrivateInputs},
};
use world_id_components::{
    constants::{MAX_CLAIMS, MERKLE_DEPTH, NUM_KEYS},
    types::{AccountInputs, CredentialInputs, PublicKey},
};

struct Public {
    now: u32,
    rp_id: Field,
    nonce: Field,
    has_aat: bool,
    trust_anchor_key_hash: Field,
    platform: u8,
    sec_level: u8,
    sec_meta: u8,
    authenticator_meta: u8,
    engine_config_hash: Field,
    strictness: u8,
    disclosed_live_capture_hash: Field,
    challenge_hash: Field,
    signal_hash: Field,
    genesis_issued_at_min: Field,
    expires_at_min: Field,
    session_id: Field,
    issuer_schema_id: Field,
}

fn public() -> Public {
    Public {
        now: NOW,
        rp_id: RP_ID,
        nonce: NONCE,
        has_aat: true,
        trust_anchor_key_hash: TRUST_ANCHOR_KEY_HASH,
        platform: PLATFORM,
        sec_level: SEC_LEVEL,
        sec_meta: SEC_META,
        authenticator_meta: AUTHENTICATOR_META,
        engine_config_hash: ENGINE_CONFIG_HASH,
        strictness: STRICTNESS,
        disclosed_live_capture_hash: 0,
        challenge_hash: CHALLENGE_HASH,
        signal_hash: SIGNAL_HASH,
        genesis_issued_at_min: GENESIS_ISSUED_AT_MIN,
        expires_at_min: EXPIRES_AT_MIN,
        session_id: SESSION_ID,
        issuer_schema_id: ISSUER_SCHEMA_ID,
    }
}

fn inputs() -> PrivateInputs {
    let mut user_pk = [PublicKey { x: 0, y: 1 }; NUM_KEYS];
    user_pk[0] = USER_PK;
    let mut claims = [0; MAX_CLAIMS];
    claims[0] = CLAIM_0;
    PrivateInputs {
        token: FlamingoTokenInputs {
            live_capture_hash: LIVE_CAPTURE_HASH,
            billing_nullifier: 0,
            nonce_salt: NONCE_SALT,
            sig: TOKEN_SIG,
        },
        account: AccountInputs {
            user_pk,
            pk_index: 0,
            sig: AUTH_SIG,
            leaf_index: LEAF_INDEX,
            siblings: SIBLINGS,
        },
        credential: CredentialInputs {
            claims,
            associated_data_hash: 0,
            genesis_issued_at: GENESIS_ISSUED_AT,
            expires_at: EXPIRES_AT,
            sub_blinding_factor: SUB_BLINDING_FACTOR,
            id: CRED_ID,
            sig: CRED_SIG,
        },
        issuer_version: ISSUER_VERSION,
        hashes_json: HashesJsonInputs {
            chunks: HASHES_JSON_CHUNKS,
            len: HASHES_JSON_LEN,
            digest_offset: DIGEST_OFFSET,
        },
        session_id_r: SESSION_ID_R,
        billing_action: 0,
        billing_oprf_output: [0, 0],
        face_values: [0; NUM_FACE_VALUES],
        credential_image_hash: 0,
    }
}

fn prove(p: Public, inputs: PrivateInputs) {
    main(
        p.now,
        p.rp_id,
        p.nonce,
        p.disclosed_live_capture_hash,
        p.challenge_hash,
        p.signal_hash,
        p.session_id,
        FLAMINGO_VERIFIER_KEY,
        p.engine_config_hash,
        p.strictness,
        p.has_aat,
        p.trust_anchor_key_hash,
        p.platform,
        p.sec_level,
        p.sec_meta,
        p.authenticator_meta,
        MERKLE_ROOT,
        p.issuer_schema_id,
        CRED_PK,
        p.genesis_issued_at_min,
        p.expires_at_min,
        inputs,
    );
}

/// Public values of a Flamingo Token without an AAT; the AAT values are zero.
fn public_without_aat() -> Public {
    let mut p = public();
    p.has_aat = false;
    p.trust_anchor_key_hash = 0;
    p.platform = 0;
    p.sec_level = 0;
    p.sec_meta = 0;
    p.authenticator_meta = 0;
    p
}

#[test(should_fail_with = "AAT values must be zero without an AAT")]
fn test_rejects_aat_values_without_an_aat() {
    let mut p = public_without_aat();
    p.sec_level = 1;
    prove(p, inputs_without_aat());
}

#[test(should_fail_with = "user_presence values 5 to 7 are reserved")]
fn test_rejects_a_reserved_user_presence() {
    let mut p = public();
    // Provider bits 0b01 with user_presence 5.
    p.authenticator_meta = 13;
    prove(p, inputs());
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_wide_authenticator_meta() {
    let mut p = public();
    p.authenticator_meta = 32;
    prove(p, inputs());
}

fn inputs_without_aat() -> PrivateInputs {
    let mut i = inputs();
    i.token.sig = TOKEN_SIG_NO_AAT;
    i.account.sig = AUTH_SIG_NO_AAT;
    i
}

#[test]
fn test_accepts_the_fixture() {
    prove(public(), inputs());
}

#[test]
fn test_accepts_a_token_without_an_aat() {
    // The Verifier signs its own time `NOW` with or without an AAT.
    prove(public_without_aat(), inputs_without_aat());
}

#[test]
fn test_accepts_a_nil_session() {
    let mut p = public();
    p.session_id = 0;
    prove(p, inputs());
}

#[test]
fn test_accepts_a_nil_signal() {
    let mut p = public();
    p.signal_hash = 0;
    let mut i = inputs();
    i.account.sig = AUTH_SIG_NO_SIGNAL;
    prove(p, i);
}

#[test(should_fail_with = "invalid authorization signature")]
fn test_rejects_another_signal() {
    let mut p = public();
    p.signal_hash += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_token_without_an_aat_as_one_with_an_aat() {
    prove(public(), inputs_without_aat());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_live_capture() {
    let mut i = inputs();
    i.token.live_capture_hash += 1;
    prove(public(), i);
}

#[test]
fn test_accepts_a_disclosed_live_capture_hash() {
    let mut p = public();
    p.disclosed_live_capture_hash = LIVE_CAPTURE_HASH;
    prove(p, inputs());
}

#[test(should_fail_with = "disclosed live capture hash is not the token's")]
fn test_rejects_another_disclosed_live_capture_hash() {
    let mut p = public();
    p.disclosed_live_capture_hash = LIVE_CAPTURE_HASH + 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_engine_config() {
    let mut p = public();
    p.engine_config_hash += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_strictness() {
    let mut p = public();
    p.strictness += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_rp_id() {
    let mut p = public();
    p.rp_id += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_nonce() {
    let mut p = public();
    p.nonce += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_nonce_salt() {
    let mut i = inputs();
    i.token.nonce_salt += 1;
    prove(public(), i);
}

/// The token must carry the derived nonce, not the RP's, even when the account authorized it.
#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_token_over_the_rp_nonce() {
    let mut i = inputs();
    i.token.sig = TOKEN_SIG_RP_NONCE;
    i.account.sig = AUTH_SIG_RP_NONCE;
    prove(public(), i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_now_with_an_aat() {
    let mut p = public();
    p.now -= 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_now_without_an_aat() {
    let mut p = public_without_aat();
    p.now -= 1;
    prove(p, inputs_without_aat());
}

#[test(should_fail_with = "call to assert_max_bit_size")]
fn test_rejects_a_wide_sec_meta() {
    let mut p = public();
    p.sec_meta = 16;
    prove(p, inputs());
}

#[test]
fn test_accepts_a_token_without_a_challenge() {
    let mut p = public();
    p.challenge_hash = 0;
    let mut i = inputs();
    i.token.sig = TOKEN_SIG_NO_CHALLENGE;
    i.account.sig = AUTH_SIG_NO_CHALLENGE;
    prove(p, i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_zero_challenge_for_a_token_with_one() {
    let mut p = public();
    p.challenge_hash = 0;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_challenge() {
    let mut p = public();
    p.challenge_hash += 1;
    prove(p, inputs());
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_credential_image() {
    let mut i = inputs();
    // Swap the first thumbnail hex digit for another one, so only the token signature catches it.
    let chunk = DIGEST_OFFSET / CHUNK_BYTES;
    let pos = DIGEST_OFFSET % CHUNK_BYTES;
    let bytes: [u8; 32] = i.hashes_json.chunks[chunk].to_be_bytes();
    let digit = bytes[pos + 1] as Field;
    let other = if digit == 0x30 { 0x31 } else { 0x30 };
    let mut weight = 1;
    for _ in 0..CHUNK_BYTES - 1 - pos {
        weight *= 256;
    }
    i.hashes_json.chunks[chunk] += (other - digit) * weight;
    prove(public(), i);
}

#[test(should_fail_with = "thumbnail key mismatch")]
fn test_rejects_an_entry_other_than_the_thumbnail() {
    let mut i = inputs();
    // Point at the digest of the first entry, which also starts a key.
    i.hashes_json.digest_offset = 18;
    prove(public(), i);
}

#[test(should_fail_with = "thumbnail entry must start a key")]
fn test_rejects_a_shifted_digest_offset() {
    let mut i = inputs();
    i.hashes_json.digest_offset -= 1;
    prove(public(), i);
}

#[test(should_fail_with = "pk_index out of range")]
fn test_rejects_a_key_index_past_the_slots() {
    let mut i = inputs();
    i.account.pk_index = 7;
    prove(public(), i);
}

#[test(should_fail_with = "Public key cannot be identity")]
fn test_rejects_an_inactive_key_slot() {
    let mut i = inputs();
    i.account.pk_index = 1;
    prove(public(), i);
}

#[test(should_fail_with = "merkle proof verification failed")]
fn test_rejects_another_registry() {
    let mut i = inputs();
    i.account.siblings[MERKLE_DEPTH - 1] += 1;
    prove(public(), i);
}

#[test(should_fail_with = "invalid authorization signature")]
fn test_rejects_an_unauthorized_result() {
    // A valid authorization of the token without an AAT does not cover the one with.
    let mut i = inputs();
    i.account.sig = AUTH_SIG_NO_AAT;
    prove(public(), i);
}

#[test(should_fail_with = "hashes.json does not match the credential claim")]
fn test_rejects_a_tampered_hashes_json() {
    let mut i = inputs();
    // Chunk 0 lies outside the thumbnail window, so only the claim check catches it.
    i.hashes_json.chunks[0] += 1;
    prove(public(), i);
}

#[test(should_fail_with = "chunk past the end must be zero")]
fn test_rejects_a_chunk_past_the_end() {
    let mut i = inputs();
    i.hashes_json.chunks[CHUNK_SLOTS - 1] = 1;
    prove(public(), i);
}

#[test(should_fail_with = "invalid credential signature")]
fn test_rejects_a_credential_of_another_account() {
    let mut i = inputs();
    i.credential.sub_blinding_factor += 1;
    prove(public(), i);
}

#[test(should_fail_with = "credential expired")]
fn test_rejects_an_expired_credential() {
    let mut p = public();
    p.now = EXPIRES_AT as u32;
    let mut i = inputs();
    i.token.sig = TOKEN_SIG_AT_EXPIRY;
    i.account.sig = AUTH_SIG_AT_EXPIRY;
    prove(p, i);
}

#[test(should_fail_with = "credential expires too early")]
fn test_rejects_a_credential_expiring_before_the_minimum() {
    let mut p = public();
    p.expires_at_min = EXPIRES_AT;
    prove(p, inputs());
}

#[test]
fn test_accepts_any_issuer_version_the_issuer_signed() {
    let mut inputs = inputs();
    inputs.issuer_version = 0;
    inputs.credential.sig = CRED_SIG_VERSION_0;
    prove(public(), inputs);
}

#[test(should_fail_with = "invalid credential signature")]
fn test_rejects_an_issuer_version_the_issuer_did_not_sign() {
    let mut inputs = inputs();
    inputs.issuer_version = 0;
    prove(public(), inputs);
}

#[test]
fn test_accepts_a_minimum_expiration_just_before_expiry() {
    let mut p = public();
    p.expires_at_min = EXPIRES_AT - 1;
    prove(p, inputs());
}

#[test(should_fail_with = "credential too recent")]
fn test_rejects_a_credential_issued_after_the_minimum() {
    let mut p = public();
    p.genesis_issued_at_min = GENESIS_ISSUED_AT + 1;
    prove(p, inputs());
}

#[test(should_fail_with = "session_id must be nil or the session commitment")]
fn test_rejects_another_session() {
    let mut p = public();
    p.session_id += 1;
    prove(p, inputs());
}

/// Packs `bytes` into sponge chunks: 31-byte big-endian integers, the last shorter.
fn chunks_of<let N: u32>(bytes: [u8; N]) -> [Field; CHUNK_SLOTS] {
    let mut chunks = [0; CHUNK_SLOTS];
    for i in 0..N {
        chunks[i / 31] = chunks[i / 31] * 256 + bytes[i] as Field;
    }
    chunks
}

#[test]
fn test_reads_a_thumbnail_in_the_final_short_chunk() {
    // 12 filler bytes put the entry across the boundary into a short final chunk.
    let json = "{\"a\":\"1234\",\"thumbnail.png\":\"00000000000000000000000000000000000000000000000000000000000000ff\"}"
        .as_bytes();
    let digest = thumbnail_digest(
        HashesJsonInputs { chunks: chunks_of(json), len: json.len(), digest_offset: 29 },
    );
    assert_eq(digest, 255);
}

#[test(should_fail_with = "H_var input is shorter than its bound")]
fn test_rejects_a_hashes_json_below_the_length_window() {
    let mut json = inputs().hashes_json;
    json.len = MIN_HASHES_JSON_BYTES - 1;
    let _ = claims_hash_v1(json);
}

#[test(should_fail_with = "thumbnail digest must be lowercase hex")]
fn test_rejects_an_uppercase_thumbnail_digest() {
    let json = "{\"a\":\"1234\",\"thumbnail.png\":\"00000000000000000000000000000000000000000000000000000000000000FF\"}"
        .as_bytes();
    let _ = thumbnail_digest(
        HashesJsonInputs { chunks: chunks_of(json), len: json.len(), digest_offset: 29 },
    );
}

#[test(should_fail_with = "thumbnail digest must be 64 hex digits")]
fn test_rejects_a_thumbnail_digest_without_its_closing_quote() {
    // 65 hex digits: the 65th byte stands where the closing quote must be.
    let json = "{\"a\":\"1234\",\"thumbnail.png\":\"00000000000000000000000000000000000000000000000000000000000000ff0\"}"
        .as_bytes();
    let _ = thumbnail_digest(
        HashesJsonInputs { chunks: chunks_of(json), len: json.len(), digest_offset: 29 },
    );
}

#[test(should_fail_with = "H_var input exceeds its bound")]
fn test_rejects_a_hashes_json_above_the_length_window() {
    let mut json = inputs().hashes_json;
    json.len = MAX_HASHES_JSON_BYTES + 1;
    let _ = claims_hash_v1(json);
}

// SECTION: billing (constraint 7)

/// A Flamingo Token for a billed RP, carrying this World ID's billing nullifier.
fn inputs_billed() -> PrivateInputs {
    let mut i = inputs();
    i.token.billing_nullifier = BILLING_NULLIFIER;
    i.token.sig = TOKEN_SIG_BILLED;
    i.account.sig = AUTH_SIG_BILLED;
    i.billing_action = BILLING_ACTION;
    i.billing_oprf_output = BILLING_OPRF_OUTPUT;
    i
}

#[test]
fn test_accepts_a_billed_token() {
    prove(public(), inputs_billed());
}

/// Without billing, the billing witness is unconstrained.
#[test]
fn test_ignores_the_billing_witness_when_not_billed() {
    let mut i = inputs();
    i.billing_action = 1;
    i.billing_oprf_output = [2, 3];
    prove(public(), i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_billing_nullifier_the_verifier_did_not_sign() {
    let mut i = inputs();
    i.token.billing_nullifier = BILLING_NULLIFIER;
    prove(public(), i);
}

#[test(should_fail_with = "billing nullifier is not this World ID's")]
fn test_rejects_another_billing_action() {
    let mut i = inputs_billed();
    i.billing_action += 1;
    prove(public(), i);
}

#[test(should_fail_with = "billing nullifier is not this World ID's")]
fn test_rejects_another_billing_oprf_output() {
    let mut i = inputs_billed();
    i.billing_oprf_output[1] += 1;
    prove(public(), i);
}

/// A signed token whose nullifier belongs to another World ID fails even with every
/// signature valid.
#[test(should_fail_with = "billing nullifier is not this World ID's")]
fn test_rejects_the_billing_nullifier_of_another_world_id() {
    let mut i = inputs_billed();
    i.token.billing_nullifier = BILLING_NULLIFIER_OTHER_LEAF;
    i.token.sig = TOKEN_SIG_BILLED_OTHER_LEAF;
    i.account.sig = AUTH_SIG_BILLED_OTHER_LEAF;
    prove(public(), i);
}

// SECTION: thumbnail window and sponge bounds

/// Packs the first `len` bytes of `bytes` into sponge chunks, the last one shorter.
fn chunks_of_len<let N: u32>(bytes: [u8; N], len: u32) -> [Field; CHUNK_SLOTS] {
    let mut chunks = [0; CHUNK_SLOTS];
    for i in 0..N {
        if i < len {
            chunks[i / 31] = chunks[i / 31] * 256 + bytes[i] as Field;
        }
    }
    chunks
}

/// `{"p":"<k filler bytes>","thumbnail.png":"<64 x f>"}`, with the entry's delimiter at `k + 7`.
fn json_with_prefix(k: u32) -> ([u8; 160], u32) {
    let head = "{\"p\":\"".as_bytes();
    let entry = "\",\"thumbnail.png\":\"".as_bytes();
    let mut json = [0; 160];
    let mut n = 0;
    for i in 0..6 {
        json[n] = head[i];
        n += 1;
    }
    for _ in 0..k {
        json[n] = 120; // 'x'
        n += 1;
    }
    for i in 0..19 {
        json[n] = entry[i];
        n += 1;
    }
    for _ in 0..64 {
        json[n] = 102; // 'f'
        n += 1;
    }
    json[n] = 34;
    json[n + 1] = 125;
    (json, n + 2)
}

/// Every position of the entry relative to the 31-byte chunks, including across a boundary.
/// The all-`f` digest also shows the reduction mod p: `(2^256 - 1) mod p`.
#[test]
fn test_reads_the_thumbnail_at_every_chunk_offset() {
    for k in 0..31 {
        let (json, len) = json_with_prefix(k);
        let digest = thumbnail_digest(
            HashesJsonInputs { chunks: chunks_of_len(json, len), len, digest_offset: k + 25 },
        );
        assert_eq(
            digest,
            6350874878119819312338956282401532410528162663560392320966563075034087161850,
        );
    }
}

#[test]
fn test_accepts_the_length_bounds() {
    for len in [MIN_HASHES_JSON_BYTES, MAX_HASHES_JSON_BYTES] {
        let _ = claims_hash_v1(
            HashesJsonInputs { chunks: [0; CHUNK_SLOTS], len, digest_offset: 0 },
        );
    }
}

/// A signed token whose nullifier belongs to this World ID at another RP fails: the query binds
/// `rp_id`.
#[test(should_fail_with = "billing nullifier is not this World ID's")]
fn test_rejects_the_billing_nullifier_of_another_rp() {
    let mut i = inputs_billed();
    i.token.billing_nullifier = BILLING_NULLIFIER_OTHER_RP;
    i.token.sig = TOKEN_SIG_BILLED_OTHER_RP;
    i.account.sig = AUTH_SIG_BILLED_OTHER_RP;
    prove(public(), i);
}

/// The Selfie Check Credential fixture's public values.
fn public_selfie() -> Public {
    let mut p = public();
    p.issuer_schema_id = FACE_SCHEMA_ID;
    p
}

/// The Selfie Check Credential fixture's private values; its `hashes.json` inputs are zero.
fn inputs_selfie() -> PrivateInputs {
    let mut i = inputs();
    i.token.sig = FACE_TOKEN_SIG;
    i.account.sig = FACE_AUTH_SIG;
    i.credential.claims = [0; MAX_CLAIMS];
    i.credential.associated_data_hash = FACE_ASSOCIATED_DATA_HASH;
    i.credential.sig = FACE_CRED_SIG;
    i.hashes_json = HashesJsonInputs { chunks: [0; CHUNK_SLOTS], len: 0, digest_offset: 0 };
    i.face_values = FACE_VALUES;
    i.credential_image_hash = CREDENTIAL_IMAGE_HASH;
    i
}

#[test]
fn test_accepts_a_selfie_check_credential_without_hashes_json() {
    prove(public_selfie(), inputs_selfie());
}

#[test]
fn test_ignores_hashes_json_for_a_selfie_check_credential() {
    let mut i = inputs_selfie();
    i.hashes_json = inputs().hashes_json;
    prove(public_selfie(), i);
}

#[test]
fn test_ignores_the_face_values_for_a_poh_credential() {
    let mut i = inputs();
    i.face_values = FACE_VALUES;
    i.credential_image_hash = CREDENTIAL_IMAGE_HASH;
    prove(public(), i);
}

#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_another_first_face_value() {
    let mut i = inputs_selfie();
    i.face_values[0] += 1;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_another_last_face_value() {
    let mut i = inputs_selfie();
    i.face_values[NUM_FACE_VALUES - 1] += 1;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_another_credential_image_hash() {
    let mut i = inputs_selfie();
    i.credential_image_hash += 1;
    prove(public_selfie(), i);
}

/// A token the Verifier signed over another image fails the fold, not the token check.
#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_a_token_over_an_image_the_credential_does_not_commit_to() {
    let mut i = inputs_selfie();
    i.credential_image_hash = CREDENTIAL_IMAGE_HASH + 1;
    i.token.sig = FACE_TOKEN_SIG_OTHER_IMAGE;
    i.account.sig = FACE_AUTH_SIG_OTHER_IMAGE;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_selfie_check_token_of_the_poh_pipeline_type() {
    let mut i = inputs_selfie();
    i.token.sig = FACE_TOKEN_SIG_ORB_TYPE;
    i.account.sig = FACE_AUTH_SIG_ORB_TYPE;
    prove(public_selfie(), i);
}

/// A PoH Credential cannot take the Selfie Check branch: the Issuer signed its schema.
#[test(should_fail_with = "invalid credential signature")]
fn test_rejects_a_poh_credential_as_a_selfie_check_credential() {
    let mut i = inputs_selfie();
    i.credential = inputs().credential;
    prove(public_selfie(), i);
}

/// A Selfie Check Credential cannot take the PoH branch: the Issuer signed its schema.
#[test(should_fail_with = "invalid credential signature")]
fn test_rejects_a_selfie_check_credential_as_a_poh_credential() {
    let mut i = inputs();
    i.credential = inputs_selfie().credential;
    prove(public(), i);
}

#[test(should_fail_with = "invalid flamingo token signature")]
fn test_rejects_a_poh_token_for_a_selfie_check_credential() {
    let mut i = inputs_selfie();
    i.token.sig = TOKEN_SIG;
    i.account.sig = AUTH_SIG;
    i.hashes_json = inputs().hashes_json;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_a_selfie_check_credential_with_only_hashes_json() {
    let mut i = inputs_selfie();
    i.face_values = [0; NUM_FACE_VALUES];
    i.hashes_json = inputs().hashes_json;
    prove(public_selfie(), i);
}

/// Unconstrained `hashes.json` inputs, out of every bound the PoH branch checks.
fn garbage_hashes_json() -> HashesJsonInputs {
    let mut chunks = [0; CHUNK_SLOTS];
    for k in 0..CHUNK_SLOTS {
        chunks[k] = -1 - k as Field;
    }
    HashesJsonInputs { chunks, len: 0xffffffff, digest_offset: 0xffffffff }
}

#[test]
fn test_ignores_garbage_hashes_json_for_a_selfie_check_credential() {
    let mut i = inputs_selfie();
    i.hashes_json = garbage_hashes_json();
    prove(public_selfie(), i);
}

#[test]
fn test_ignores_garbage_face_values_for_a_poh_credential() {
    let mut i = inputs();
    for k in 0..NUM_FACE_VALUES {
        i.face_values[k] = -1 - k as Field;
    }
    i.credential_image_hash = -1;
    prove(public(), i);
}

#[test]
fn test_accepts_a_billed_selfie_check_token() {
    let mut i = inputs_selfie();
    i.token.billing_nullifier = BILLING_NULLIFIER;
    i.token.sig = FACE_TOKEN_SIG_BILLED;
    i.account.sig = FACE_AUTH_SIG_BILLED;
    i.billing_action = BILLING_ACTION;
    i.billing_oprf_output = BILLING_OPRF_OUTPUT;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_another_face_value_before_the_image() {
    let mut i = inputs_selfie();
    i.face_values[2] += 1;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "face values do not match the credential associated data")]
fn test_rejects_another_face_value_after_the_image() {
    let mut i = inputs_selfie();
    i.face_values[3] += 1;
    prove(public_selfie(), i);
}

#[test(should_fail_with = "issuer_schema_id is not a Credential WIP-202 proves")]
fn test_rejects_another_credential_schema() {
    let mut p = public();
    p.issuer_schema_id = 2;
    prove(p, inputs());
}
