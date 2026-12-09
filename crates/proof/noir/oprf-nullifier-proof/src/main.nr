// The World ID OPRF Nullifier Proof: `circom/main/OPRFNullifierProof.circom` on WIP-100 components.
use world_id_components::{
    authentication,
    constants::MERKLE_DEPTH,
    credential::{self, CredentialPublic},
    oprf,
    session,
    types::{AccountInputs, CredentialInputs, PublicKey},
    utils,
};

/// Returns the nullifier of the World ID's query for `rp_id` and `action`, which an Authenticator
/// key registered under `merkle_root` signed, for a Credential `cred_pk` issued to the World ID.
fn main(
    issuer_schema_id: pub Field,
    cred_pk: pub PublicKey,
    current_timestamp: pub Field,
    cred_genesis_issued_at_min: pub Field,
    merkle_root: pub Field,
    depth: pub Field,
    rp_id: pub Field,
    action: pub Field,
    oprf_pk: pub [Field; 2],
    signal_hash: pub Field,
    nonce: pub Field,
    id_commitment: pub Field,
    account: AccountInputs,
    credential: CredentialInputs,
    issuer_version: Field,
    beta: Field,
    dlog_e: Field,
    dlog_s: Field,
    oprf_response_blinded: [Field; 2],
    oprf_response: [Field; 2],
    id_commitment_r: Field,
) -> pub Field {
    // `depth` stays a public input for the circom interface; WIP-100 fixes it.
    assert(depth == MERKLE_DEPTH as Field, "depth must be 30");

    let blinded = oprf::query(account.leaf_index, rp_id, action, beta);
    let leaf_index = authentication::verify(merkle_root, blinded.query(), account);

    let public = CredentialPublic {
        cred_pk,
        issuer_schema_id,
        genesis_issued_at_min: cred_genesis_issued_at_min,
    };
    // `current_timestamp` is range-checked to 32 bits (WIP-100 §6.2), where circom allows 64.
    let _ = credential::verify(
        public,
        issuer_version,
        current_timestamp,
        leaf_index,
        credential,
    );

    session::verify(id_commitment, leaf_index, id_commitment_r);

    // `signal_hash` and `nonce` are otherwise unused, as in circom's squares.
    utils::pin(signal_hash);
    utils::pin(nonce);

    oprf::nullifier(
        blinded,
        PublicKey { x: oprf_pk[0], y: oprf_pk[1] },
        dlog_e,
        dlog_s,
        oprf_response,
        oprf_response_blinded,
    )
}

mod tests {
    use super::main;
    use poseidon2::bn254::permutation;
    use world_id_components::{
        constants::{MAX_CLAIMS, MERKLE_DEPTH, NUM_KEYS},
        types::{AccountInputs, CredentialInputs, PublicKey, Signature},
    };

    // The `Prover.toml` fixture, built and checked against circom by `crates/proof/src/oprf_fixtures.rs`.
    global ISSUER_SCHEMA_ID: Field = 4242;
    global CURRENT_TIMESTAMP: Field = 1783446000;
    global CRED_GENESIS_ISSUED_AT_MIN: Field = 1500000000;
    global MERKLE_ROOT: Field =
        14215929515479009984751917935014344082150835663566579083007945264825305524498;
    global DEPTH: Field = 30;
    global RP_ID: Field = 42;
    global ACTION: Field = 7;
    global SIGNAL_HASH: Field = 11259375;
    global NONCE: Field = 1234567890;
    global ID_COMMITMENT: Field =
        6697484268586176009119486561889585674186999134622438745286630469585729473719;
    global ISSUER_VERSION: Field = 1;
    global BETA: Field = 13579;
    global DLOG_E: Field =
        16212122763773334922126566364608123138869788992352237649940814320919590710636;
    global DLOG_S: Field =
        846143062934724822141655943647606819193856756507782358959398855503352421571;
    global ID_COMMITMENT_R: Field = 555;
    global OPRF_PK: [Field; 2] = [
        13110737332748686957213227532372331804841484462026817228789345888724719252100,
        11316413608138461200472475322997510655221648250692048780718147382621096522287,
    ];
    global OPRF_RESPONSE_BLINDED: [Field; 2] = [
        13283055214181938479830361680378634993300536193185484420066380753590137411667,
        2013811462829014807734467315499294175959442065489490862321598504356040874926,
    ];
    global OPRF_RESPONSE: [Field; 2] = [
        15199309191505325068025359431056482424429458783834133776029717814690846384376,
        392086786055219379653052507096045466780790125337493060113784070011421509187,
    ];
    global CRED_PK: PublicKey = PublicKey {
        x: 19037598474602150174935475944965340829216795940473064039209388058233204431288,
        y: 3549932221586364715003722955756497910920276078443163728621283280434115857197,
    };
    global USER_PK: PublicKey = PublicKey {
        x: 9230889302806843410427776577603967869139681576051679463468697945589251186930,
        y: 13340734779535463242937595182271680716556898913154048933923051173366500594068,
    };
    global ACCOUNT_SIG: Signature = Signature {
        s: 1681220675993337797148500110031322552887286413812086167700762151621902744665,
        r: [
            1405034206154060298702159531233983014459651702152112061788110491824280557831,
            19863572924979403198348818887766025464442640459653606878395801368178987548994,
        ],
    };
    global CLAIMS: [Field; MAX_CLAIMS] = [1111, 2222, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    global CREDENTIAL: CredentialInputs = CredentialInputs {
        claims: CLAIMS,
        associated_data_hash: 0,
        genesis_issued_at: 1600000000,
        expires_at: 1900000000,
        sub_blinding_factor: 777,
        id: 7,
        sig: Signature {
            s: 2043379088732671797449264981915744684042027768183427259180294663923597905119,
            r: [
                9519353764200839087707500480534363399428309547852286852461571418002075503798,
                8539577165571847083220726998820376026693673216902476599120056915753419702111,
            ],
        },
    };
    /// The circom `OprfNullifier(30)` output for the fixture, also the WIP-100 A1.10 nullifier.
    global NULLIFIER: Field =
        382023449302451689820058732184955704061094725219916843543873533324687804555;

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
        user_pk[0] = USER_PK;
        AccountInputs {
            user_pk,
            pk_index: 0,
            sig: ACCOUNT_SIG,
            leaf_index: 1,
            siblings: siblings(),
        }
    }

    /// The circuit's inputs, so that each test changes only what it is about.
    struct Inputs {
        issuer_schema_id: Field,
        cred_pk: PublicKey,
        current_timestamp: Field,
        cred_genesis_issued_at_min: Field,
        merkle_root: Field,
        depth: Field,
        rp_id: Field,
        action: Field,
        oprf_pk: [Field; 2],
        signal_hash: Field,
        nonce: Field,
        id_commitment: Field,
        account: AccountInputs,
        credential: CredentialInputs,
        issuer_version: Field,
        beta: Field,
        dlog_e: Field,
        dlog_s: Field,
        oprf_response_blinded: [Field; 2],
        oprf_response: [Field; 2],
        id_commitment_r: Field,
    }

    fn fixture() -> Inputs {
        Inputs {
            issuer_schema_id: ISSUER_SCHEMA_ID,
            cred_pk: CRED_PK,
            current_timestamp: CURRENT_TIMESTAMP,
            cred_genesis_issued_at_min: CRED_GENESIS_ISSUED_AT_MIN,
            merkle_root: MERKLE_ROOT,
            depth: DEPTH,
            rp_id: RP_ID,
            action: ACTION,
            oprf_pk: OPRF_PK,
            signal_hash: SIGNAL_HASH,
            nonce: NONCE,
            id_commitment: ID_COMMITMENT,
            account: account(),
            credential: CREDENTIAL,
            issuer_version: ISSUER_VERSION,
            beta: BETA,
            dlog_e: DLOG_E,
            dlog_s: DLOG_S,
            oprf_response_blinded: OPRF_RESPONSE_BLINDED,
            oprf_response: OPRF_RESPONSE,
            id_commitment_r: ID_COMMITMENT_R,
        }
    }

    fn run(i: Inputs) -> Field {
        main(
            i.issuer_schema_id,
            i.cred_pk,
            i.current_timestamp,
            i.cred_genesis_issued_at_min,
            i.merkle_root,
            i.depth,
            i.rp_id,
            i.action,
            i.oprf_pk,
            i.signal_hash,
            i.nonce,
            i.id_commitment,
            i.account,
            i.credential,
            i.issuer_version,
            i.beta,
            i.dlog_e,
            i.dlog_s,
            i.oprf_response_blinded,
            i.oprf_response,
            i.id_commitment_r,
        )
    }

    #[test]
    fn test_main_outputs_the_circom_nullifier() {
        assert_eq(run(fixture()), NULLIFIER);
    }

    #[test]
    fn test_main_accepts_no_session() {
        let mut i = fixture();
        i.id_commitment = 0;
        assert_eq(run(i), NULLIFIER);
    }

    /// `signal_hash` and `nonce` are not signed, as in circom: any value proves.
    #[test]
    fn test_main_accepts_any_signal_hash_and_nonce() {
        let mut i = fixture();
        i.signal_hash = 0;
        i.nonce = 0;
        assert_eq(run(i), NULLIFIER);
    }

    #[test(should_fail_with = "depth must be 30")]
    fn test_main_rejects_depth_31() {
        let mut i = fixture();
        i.depth = 31;
        let _ = run(i);
    }

    // SECTION: World ID authentication

    #[test(should_fail_with = "invalid authorization signature")]
    fn test_main_rejects_another_action() {
        let mut i = fixture();
        i.action += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "merkle proof verification failed")]
    fn test_main_rejects_another_merkle_root() {
        let mut i = fixture();
        i.merkle_root += 1;
        let _ = run(i);
    }

    // SECTION: Credential

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_issuer_schema_id() {
        let mut i = fixture();
        i.issuer_schema_id += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_issuer_key() {
        let mut i = fixture();
        i.cred_pk = PublicKey { x: 0 - CRED_PK.x, y: CRED_PK.y };
        let _ = run(i);
    }

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_issuer_version() {
        let mut i = fixture();
        i.issuer_version += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_claim() {
        let mut i = fixture();
        i.credential.claims[14] = 1;
        let _ = run(i);
    }

    #[test]
    fn test_main_accepts_the_last_second_before_expiry() {
        let mut i = fixture();
        i.current_timestamp = CREDENTIAL.expires_at - 1;
        assert_eq(run(i), NULLIFIER);
    }

    #[test(should_fail_with = "credential expired")]
    fn test_main_rejects_an_expired_credential() {
        let mut i = fixture();
        i.current_timestamp = CREDENTIAL.expires_at;
        let _ = run(i);
    }

    /// circom accepts `current_timestamp = p - 1`, which wraps below every expiry.
    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_current_timestamp_minus_one() {
        let mut i = fixture();
        i.current_timestamp = -1;
        let _ = run(i);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_current_timestamp_2_pow_32() {
        let mut i = fixture();
        i.current_timestamp = 0x100000000;
        let _ = run(i);
    }

    #[test]
    fn test_main_accepts_a_minimum_equal_to_genesis() {
        let mut i = fixture();
        i.cred_genesis_issued_at_min = CREDENTIAL.genesis_issued_at;
        assert_eq(run(i), NULLIFIER);
    }

    #[test(should_fail_with = "credential too recent")]
    fn test_main_rejects_a_minimum_after_genesis() {
        let mut i = fixture();
        i.cred_genesis_issued_at_min = CREDENTIAL.genesis_issued_at + 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_a_minimum_of_minus_one() {
        let mut i = fixture();
        i.cred_genesis_issued_at_min = -1;
        let _ = run(i);
    }

    // SECTION: session

    #[test(should_fail_with = "session_id must be nil or the session commitment")]
    fn test_main_rejects_another_id_commitment() {
        let mut i = fixture();
        i.id_commitment += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "session_id must be nil or the session commitment")]
    fn test_main_rejects_another_id_commitment_r() {
        let mut i = fixture();
        i.id_commitment_r += 1;
        let _ = run(i);
    }

    // SECTION: OPRF

    #[test(should_fail_with = "beta must not be zero")]
    fn test_main_rejects_zero_beta() {
        let mut i = fixture();
        i.beta = 0;
        let _ = run(i);
    }

    #[test(should_fail_with = "oprf_response_blinded must equal beta * oprf_response")]
    fn test_main_rejects_another_blinded_response() {
        let mut i = fixture();
        i.oprf_response_blinded = [OPRF_RESPONSE_BLINDED[0] + 1, OPRF_RESPONSE_BLINDED[1]];
        let _ = run(i);
    }

    #[test(should_fail_with = "OPRF response must be in prime order subgroup")]
    fn test_main_rejects_a_small_order_response() {
        let mut i = fixture();
        i.oprf_response = [0, -1];
        let _ = run(i);
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_main_rejects_another_oprf_pk() {
        let mut i = fixture();
        i.oprf_pk = [0 - OPRF_PK[0], OPRF_PK[1]];
        let _ = run(i);
    }

    /// circom only checks `oprf_pk` is on the curve; Noir also rejects small-order keys.
    #[test(should_fail_with = "Point is not in the correct subgroup")]
    fn test_main_rejects_a_small_order_oprf_pk() {
        let mut i = fixture();
        i.oprf_pk = [0, -1];
        let _ = run(i);
    }

    #[test(should_fail_with = "Point a must not be identity")]
    fn test_main_rejects_an_identity_oprf_pk() {
        let mut i = fixture();
        i.oprf_pk = [0, 1];
        let _ = run(i);
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_main_rejects_a_wrong_dlog_e() {
        let mut i = fixture();
        i.dlog_e += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_a_non_canonical_dlog_s() {
        let mut i = fixture();
        i.dlog_s += 2736030358979909402780800718157159386076813972158567259200215660948447373041;
        let _ = run(i);
    }

    // SECTION: edge cases

    #[test(should_fail_with = "invalid authorization signature")]
    fn test_main_rejects_another_rp_id() {
        let mut i = fixture();
        i.rp_id += 1;
        let _ = run(i);
    }

    /// The fixture's `associated_data_hash` is `0`, so a nonzero one shows the signature covers it.
    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_associated_data_hash() {
        let mut i = fixture();
        i.credential.associated_data_hash = 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_credential_id() {
        let mut i = fixture();
        i.credential.id += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "invalid credential signature")]
    fn test_main_rejects_another_sub_blinding_factor() {
        let mut i = fixture();
        i.credential.sub_blinding_factor += 1;
        let _ = run(i);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_a_minimum_of_2_pow_64() {
        let mut i = fixture();
        i.cred_genesis_issued_at_min = 0x10000000000000000;
        let _ = run(i);
    }

    #[test(should_fail_with = "Public key cannot be identity")]
    fn test_main_rejects_an_identity_issuer_key() {
        let mut i = fixture();
        i.cred_pk = PublicKey { x: 0, y: 1 };
        let _ = run(i);
    }

    #[test(should_fail)]
    fn test_main_rejects_a_small_order_issuer_key() {
        let mut i = fixture();
        i.cred_pk = PublicKey { x: 0, y: -1 };
        let _ = run(i);
    }

    /// The inputs the Rust prover passes without a session.
    #[test]
    fn test_main_accepts_no_session_with_a_zero_blinder() {
        let mut i = fixture();
        i.id_commitment = 0;
        i.id_commitment_r = 0;
        assert_eq(run(i), NULLIFIER);
    }

    #[test(should_fail_with = "call to assert_max_bit_size")]
    fn test_main_rejects_a_non_canonical_beta() {
        let mut i = fixture();
        i.beta += 2736030358979909402780800718157159386076813972158567259200215660948447373041;
        let _ = run(i);
    }

    #[test(should_fail_with = "Challenge verification failed")]
    fn test_main_rejects_a_wrong_dlog_s() {
        let mut i = fixture();
        i.dlog_s += 1;
        let _ = run(i);
    }
}
