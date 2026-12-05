//! WIP-202 Proof of Embedding Similarity.
//!
//! Proves that a WIP-201 Flamingo Verifier matched a live capture, and an optional challenge,
//! to the image committed in the prover's Credential, and that the World ID account
//! holding the Credential authorized the result.
//!
//! Two Credentials are supported, selected by the Issuer-signed `issuer_schema_id`: the PoH
//! Credential, whose claim commits to `hashes.json`, and, temporarily, the Selfie Check
//! Credential, whose `associated_data_hash` commits to the face PCP.
pub(crate) mod constants;
pub(crate) mod face_binding;
pub(crate) mod hashes_json;
pub(crate) mod types;
mod test_fixtures;
mod tests;

use constants::{
    CLAIM_INDEX, DS_WIP_202_AUTH, DS_WIP_202_NONCE, FACE_PIPELINE_TYPE, FACE_SCHEMA_ID,
    PIPELINE_TYPE, POH_SCHEMA_ID,
};
use flamingo_token::{FlamingoTokenClaims, FlamingoTokenPublic};
use poseidon2::bn254::permutation;
use types::PrivateInputs;
use world_id_components::{
    authentication,
    constants::{DS_NULLIFIER, DS_QUERY},
    credential::{self, CredentialPublic},
    session,
    types::PublicKey,
};

/// Numbers refer to WIP-202 §4.7 Circuit Constraints; they hold jointly, so order follows data flow.
fn main(
    // Proof time
    now: pub u32,
    // RP request
    rp_id: pub Field,
    nonce: pub Field,
    disclosed_live_capture_hash: pub Field,
    challenge_hash: pub Field,
    signal_hash: pub Field,
    session_id: pub Field,
    // WIP-201 Flamingo Token
    flamingo_verifier_key: pub PublicKey,
    engine_config_hash: pub Field,
    strictness: pub u8,
    // Its AAT values
    has_aat: pub bool,
    trust_anchor_key_hash: pub Field,
    platform: pub u8,
    sec_level: pub u8,
    sec_meta: pub u8,
    authenticator_meta: pub u8,
    // World ID and Credential
    merkle_root: pub Field,
    issuer_schema_id: pub Field,
    cred_pk: pub PublicKey,
    genesis_issued_at_min: pub Field,
    expires_at_min: pub Field,
    inputs: PrivateInputs,
) {
    // The Credential's schema selects its binding and pipeline type. The Issuer signs
    // `issuer_schema_id`, so the prover cannot pick the branch. The inputs of the other branch are
    // unconstrained; every check over them stays inside its branch, where Noir drops it.
    let is_face = issuer_schema_id == FACE_SCHEMA_ID;
    // Any other schema would take the PoH branch with another Issuer's claim.
    assert(
        (issuer_schema_id == POH_SCHEMA_ID) | is_face,
        "issuer_schema_id is not a Credential WIP-202 proves",
    );
    let mut credential_digest = inputs.credential_image_hash;
    let mut pipeline_type = FACE_PIPELINE_TYPE;
    if !is_face {
        // 3a.2 The thumbnail digest is the Credential image the token must have compared.
        credential_digest = hashes_json::thumbnail_digest(inputs.hashes_json);
        pipeline_type = PIPELINE_TYPE;
    }

    // 1.1 The token's nonce is fresh per Flamingo request and bound to the RP's `nonce`.
    let flamingo_nonce = permutation::t3([DS_WIP_202_NONCE, nonce, inputs.token.nonce_salt])[1];

    // 1.2 Flamingo Token verification; fixing the type and the entries binds the Credential image,
    // live capture and challenge. A zero `challenge_hash` means the token compared no challenge.
    let flamingo_public = FlamingoTokenPublic {
        verifier_key: flamingo_verifier_key,
        now: now as Field,
        aud: rp_id,
        nonce: flamingo_nonce,
        has_aat: has_aat as Field,
        trust_anchor_key_hash,
        platform: platform as Field,
        sec_level: sec_level as Field,
        sec_meta: sec_meta as Field,
        authenticator_meta: authenticator_meta as Field,
        // WIP-202 checks no Authenticator build version for now.
        min_build_version: 0,
        engine_config_hash,
    };
    let billing_nullifier = inputs.token.billing_nullifier;
    let token_claims = FlamingoTokenClaims {
        entry_hashes: [credential_digest, inputs.token.live_capture_hash, challenge_hash, 0],
        pipeline_type,
        strictness: strictness as Field,
        billing_nullifier,
    };
    let digest = flamingo_token::verify(flamingo_public, token_claims, inputs.token.sig);

    // 2. The proof discloses the live capture's hash, or `0`.
    assert(
        disclosed_live_capture_hash * (disclosed_live_capture_hash - inputs.token.live_capture_hash)
            == 0,
        "disclosed live capture hash is not the token's",
    );

    // 4. World ID Authentication over the authorization message, which also binds the
    // RP's signal. One `leaf_index` witness binds the World ID, the Credential and the session.
    let message = permutation::t8([
        DS_WIP_202_AUTH,
        digest,
        flamingo_verifier_key.x,
        flamingo_verifier_key.y,
        signal_hash,
        0,
        0,
        0,
    ])[1];
    let leaf_index = authentication::verify(merkle_root, message, inputs.account);

    // 5. Session commitment.
    session::verify(session_id, leaf_index, inputs.session_id_r);

    // 6. Credential verification. The `issuer_version` stays private.
    let claims = credential::verify(
        CredentialPublic { cred_pk, issuer_schema_id, genesis_issued_at_min },
        inputs.issuer_version,
        now as Field,
        leaf_index,
        inputs.credential,
    );
    // The RP's minimum expiration, as in Uniqueness and Session Proofs. Both values are
    // range-checked here, so the comparison runs over integers.
    expires_at_min.assert_max_bit_size::<64>();
    inputs.credential.expires_at.assert_max_bit_size::<64>();
    assert(
        (expires_at_min as u64) < (inputs.credential.expires_at as u64),
        "credential expires too early",
    );

    // 7. Billing nullifier ownership: `0` means the RP is not billed, anything else must be this
    // World ID's WIP-107 nullifier for `rp_id`, recomputed as in the Uniqueness Proof.
    // Unlike the Uniqueness Proof, the circuit doesn't re-verify the OPRF evaluation, neither the
    // DLogEq proof against the RP's OPRF key nor the output's curve membership: registration
    // proved both for every registered nullifier, and the Verifier signs only registered ones.
    // A registered nullifier of another World ID or RP would satisfy this check only through a
    // Poseidon2 collision (WIP-202 Rationale 8).
    let billing_query = permutation::t4([DS_QUERY, leaf_index, rp_id, inputs.billing_action])[1];
    let own_nullifier = permutation::t4([
        DS_NULLIFIER,
        billing_query,
        inputs.billing_oprf_output[0],
        inputs.billing_oprf_output[1],
    ])[1];
    assert(
        billing_nullifier * (billing_nullifier - own_nullifier) == 0,
        "billing nullifier is not this World ID's",
    );

    if is_face {
        // 3b. The face PCP, with the compared image, is what the Issuer committed to.
        assert(
            face_binding::associated_data_hash(inputs.face_values, inputs.credential_image_hash)
                == inputs.credential.associated_data_hash,
            "face values do not match the credential associated data",
        );
    } else {
        // 3a.1 `hashes.json` is what the Issuer committed to.
        assert(
            hashes_json::claims_hash_v1(inputs.hashes_json) == claims[CLAIM_INDEX],
            "hashes.json does not match the credential claim",
        );
    }
}
