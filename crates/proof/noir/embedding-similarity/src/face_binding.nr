// Selfie Check Credential binding: the Credential's `associated_data_hash` is a fold over the face
// PCP values, one of which is the hash of the Credential image the token compared.
//
// Each fold step is `acc = H_var(FACE_SHARE_HASH_V1, be32(acc) || be32(v))` from `acc = 0`. Its 64
// bytes are the sponge chunks `acc[0..31]`, `acc[31] || v[0..30]` and `v[30..32]`, one permutation.
use poseidon2::bn254::permutation;
use world_id_components::var_hash::safe_tag;

/// Face values the fold covers besides the Credential image hash.
pub global NUM_FACE_VALUES: u32 = 8;

/// Position of the Credential image hash among the 9 fold values.
global IMAGE_INDEX: u32 = 3;

/// SAFE tag of the `FACE_SHARE_HASH_V1` sponge for its only input length, 64 bytes.
global FOLD_TAG: Field = comptime { safe_tag("FACE_SHARE_HASH_V1".as_bytes(), 64) };

/// The `associated_data_hash` of a Selfie Check Credential, with `values` the fold values
/// `v_0, v_1, v_2, v_4, ..., v_8` and `credential_image_hash` the value `v_3`.
pub fn associated_data_hash(
    values: [Field; NUM_FACE_VALUES],
    credential_image_hash: Field,
) -> Field {
    // `acc = 0` is a constant, so the first step decomposes no accumulator.
    let mut acc_bytes: [u8; 32] = [0; 32];
    let mut acc = 0;
    for i in 0..NUM_FACE_VALUES + 1 {
        let v = if i < IMAGE_INDEX {
            values[i]
        } else if i == IMAGE_INDEX {
            credential_image_hash
        } else {
            values[i - 1]
        };
        acc = fold_step(acc_bytes, v);
        if i < NUM_FACE_VALUES {
            acc_bytes = acc.to_be_bytes();
        }
    }
    acc
}

/// One fold step over the accumulator's 32 big-endian bytes and the next value.
pub fn fold_step(acc_bytes: [u8; 32], v: Field) -> Field {
    // `to_be_bytes` constrains the canonical encoding, as the Issuer's `be32` is.
    let v_bytes: [u8; 32] = v.to_be_bytes();
    let mut chunk_0 = 0;
    for i in 0..31 {
        chunk_0 = chunk_0 * 256 + acc_bytes[i] as Field;
    }
    let mut chunk_1 = acc_bytes[31] as Field;
    for i in 0..30 {
        chunk_1 = chunk_1 * 256 + v_bytes[i] as Field;
    }
    // The last chunk is the integer of its remaining two bytes.
    let chunk_2 = v_bytes[30] as Field * 256 + v_bytes[31] as Field;

    let mut state: [Field; 16] = [0; 16];
    state[0] = chunk_0;
    state[1] = chunk_1;
    state[2] = chunk_2;
    state[15] = FOLD_TAG;
    permutation::t16(state)[0]
}

mod tests {
    use super::fold_step;

    /// The `FACE_SHARE_HASH_V1` fold of the share `{version: "1.0", share_data: "c2hhcmU="}`, as
    /// pinned by the Issuer's implementation: `H_var("", "1.0")` and `H_var("", "c2hhcmU=")`.
    #[test]
    fn test_matches_the_issuer_share_vector() {
        let version = 0x0eede3dbf3d59e279331d4b8f9749c46baa34b261bc1b920e6b2416db95838fd;
        let share_data = 0x2efdae21c1efb80babd1872656a4bed63297fd0e217bcaf387e5b43d206c851c;
        let acc = fold_step([0; 32], version);
        let acc = fold_step(acc.to_be_bytes(), share_data);
        assert_eq(acc, 0x10928ef1fc6ef9f9a571486e67a1bb35d1370bcf9b7460364e551c9d6aa208ca);
    }

    /// The fold over the test face PCP of the Rust fixture generator, computed by a port of the
    /// Issuer's implementation.
    #[test]
    fn test_matches_the_issuer_associated_data_vector() {
        let values = [
            1,
            0x16f06fbf72ab4782f4a5a325b66baa9601761cffce37b2cf4e884d9f5ea06c37,
            23,
            0x158e492487c7985b5edd1b4dbe5afa5f22e95f84afbe2a6ba7aec15b1448ecad,
            0x0ce037ca3fe10f911b26137b2bd80eb37bebb804901335fc84cccd8b3d5f2288,
            0x056bcc23ddc955c9a2f12271f8dd47a4ac2110ad373121f0e871f8ceaf80c109,
            0x1ea5f5c42b7b474138e11b16d1c4c0b26390cd259cdf56d43e6341ed9d75d546,
            0x1429ee427894a9b922103ce27db0026040601a7bec611502d0810c8506e57b5c,
        ];
        let image = 0x14026baba821b7a03a07caa44ba650d72e21b7aaf1c3fd457b2c7a7e56f33e82;
        assert_eq(
            super::associated_data_hash(values, image),
            0x07e1889618f336ad8c19052a697fb8f94e6c0135bbc19789531be102a0fe43b8,
        );
    }
}
