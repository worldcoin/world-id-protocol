// Constants of the WIP-202 Proof of Embedding Similarity; shared ones are in `world_id_components`.
//
// Domain separators are the ASCII bytes of the quoted tag read as a big-endian
// integer (all tags are shorter than 31 bytes, so no reduction occurs).

/// The WIP-201 `pipeline_type` WIP-202 requires: the hash of
/// `WORLD-ID/WIP-202/FLAMINGO-TYPE/V1<3>(credential_thumbnail#sha256,live_capture#sha256,challenge#sha256?,live_capture_evidence*)` (WIP-202 §4.3).
pub global PIPELINE_TYPE: Field =
    0x0004b6a9270b5e3d99d8d138d65b2e67058bf65660fe62c42d2dde77a775f2c5;

/// The WIP-201 `pipeline_type` of a Selfie Check Credential proof: the hash of
/// `WORLD-ID/WIP-202/FLAMINGO-FACE-TYPE/V1<3>(credential_image#hvar,live_capture#sha256,challenge#sha256?,live_capture_evidence*)`.
pub global FACE_PIPELINE_TYPE: Field =
    0x187e74625bc2dfb4b0822837594d8659679581d9eac9c4ea11208909f4bf6a66;

/// `issuer_schema_id` of the PoH Credential.
pub global POH_SCHEMA_ID: Field = 1;

/// `issuer_schema_id` of the Selfie Check Credential, the temporary second Credential WIP-202 proves.
pub global FACE_SCHEMA_ID: Field = 11;

/// Credential claim holding the PCP `hashes.json` commitment.
pub global CLAIM_INDEX: u32 = 0;

/// The `"thumbnail.png":"` key of the thumbnail entry.
pub global THUMBNAIL_KEY: [u8; 17] = "\"thumbnail.png\":\"".as_bytes();

/// Hex digits of a SHA-256 digest.
pub global DIGEST_HEX_LEN: u32 = 64;

/// Accepted `hashes.json` lengths. A v3 PCP `hashes.json` is about 4.3 KB and a v2.8 one up to
/// about 5.4 KB. The SAFE tag table costs about 3 R1CS constraints per accepted length.
pub global MIN_HASHES_JSON_BYTES: u32 = 1024;
pub global MAX_HASHES_JSON_BYTES: u32 = 6144;

/// Bytes per `H_var` chunk, from the shared library.
pub use world_id_components::var_hash::CHUNK_BYTES;

/// Sponge chunks of a maximum-length `hashes.json`.
pub global NUM_CHUNKS: u32 = (MAX_HASHES_JSON_BYTES + CHUNK_BYTES - 1) / CHUNK_BYTES;

/// Chunks spanned by the 83-byte thumbnail window (delimiter, key, digest, quote).
pub global WINDOW_CHUNKS: u32 = 4;

/// Chunk slots of `hashes_json`, `⌈MAX_HASHES_JSON_BYTES / 31⌉` as WIP-202 §4.6 specifies. The
/// thumbnail window needs no slack: `digest_offset + 64 < len` keeps its last chunk below
/// `NUM_CHUNKS`.
pub global CHUNK_SLOTS: u32 = NUM_CHUNKS;

/// Account authorization (`DS_WIP_202_AUTH`): b"WORLD-ID/WIP-202/AUTH".
pub global DS_WIP_202_AUTH: Field = 127603488023523044162070750169730750023380107613256;

/// Flamingo request nonce (`DS_WIP_202_NONCE`): b"WORLD-ID/WIP-202/NONCE".
pub global DS_WIP_202_NONCE: Field = 32666492934021899305490112043451072005985363282510661;
