use super::*;
use crate::{
    EdDSAPrivateKey, EdDSAPublicKey, EmbeddingSimilarityProof, POH_ISSUER_SCHEMA_ID,
    SELFIE_CHECK_ISSUER_SCHEMA_ID,
    authenticator_assertion::{AatPublicValues, AatRequirements},
};
use alloy::{
    signers::{SignerSync, local::PrivateKeySigner},
    uint,
};
use k256::ecdsa::SigningKey;
use ruint::aliases::U256;
use serde_json::json;

fn field(n: u64) -> FieldElement {
    FieldElement::from(n)
}

fn action_with_prefix(prefix: OprfPrefix, n: u64) -> FieldElement {
    let v = U256::from(n) | (U256::from(prefix as u8) << 248);
    FieldElement::try_from(v).expect("test value fits in field")
}

fn params() -> EmbeddingSimilarityParams {
    EmbeddingSimilarityParams {
        action: action_with_prefix(OprfPrefix::EmbeddingSimilarity, 7),
        challenge_hash: Some(field(0xc0ffee)),
        strictness: 2,
        return_live_capture: false,
        aat: Some(AatRequirements { required: true }),
    }
}

fn signature() -> alloy::signers::Signature {
    PrivateKeySigner::from_signing_key(SigningKey::from_bytes(&[1u8; 32].into()).unwrap())
        .sign_message_sync(b"test")
        .expect("can sign")
}

fn request(proof_type: ProofType, session_id: SessionRef) -> ProofRequest {
    ProofRequest {
        id: "req_es".into(),
        version: RequestVersion::V1,
        proof_type,
        session_id,
        created_at: 1_735_689_600,
        expires_at: 1_735_689_900,
        rp_id: RpId::new(1),
        oprf_key_id: OprfKeyId::new(uint!(1_U160)),
        signature: signature(),
        nonce: field(1),
        requests: vec![RequestItem::embedding_similarity(
            "poh".into(),
            None,
            None,
            None,
        )],
        constraints: None,
        proof_scheme: None,
    }
}

fn es_request() -> ProofRequest {
    request(ProofType::EmbeddingSimilarity(params()), SessionRef::None)
}

fn public_key(seed: u8) -> EdDSAPublicKey {
    EdDSAPrivateKey::from_bytes([seed; 32]).public()
}

fn es_item() -> EmbeddingSimilarityResponseItem {
    EmbeddingSimilarityResponseItem {
        identifier: "poh".into(),
        issuer_schema_id: POH_ISSUER_SCHEMA_ID,
        proof: EmbeddingSimilarityProof {
            proof: provekit_common::WhirR1CSProof {
                narg_string: vec![1, 2, 3],
                hints: vec![4, 5],
                #[cfg(debug_assertions)]
                pattern: vec![],
            },
            now: 1_735_689_650,
            disclosed_live_capture_hash: field(12),
            flamingo_verifier_key: public_key(1),
            engine_config_hash: field(10),
            strictness: 2,
            aat: Some(AatPublicValues {
                trust_anchor_key_hash: field(9),
                platform: 2,
                sec_level: 1,
                sec_meta: 3,
                authenticator_meta: 10,
            }),
            merkle_root: field(11),
            cred_pk: public_key(2),
        },
        signing_key_attestation: vec![0xde, 0xad].into(),
    }
}

fn response(embedding_similarity: Option<EmbeddingSimilarityResponseItem>) -> ProofResponse {
    ProofResponse {
        id: "req_es".into(),
        version: RequestVersion::V1,
        session_id: None,
        error: None,
        responses: vec![],
        embedding_similarity,
    }
}

fn groth16_item() -> ResponseItem {
    ResponseItem::new_uniqueness(
        "poh".into(),
        1,
        ZeroKnowledgeProof::default(),
        field(5).into(),
        1_735_689_600,
    )
}

#[test]
fn proof_type_wire_encoding_is_flat() {
    let proof_type = ProofType::EmbeddingSimilarity(params());
    let expected = json!({
        "proof_type": "embedding_similarity",
        "action": params().action,
        "challenge_hash": params().challenge_hash,
        "strictness": 2,
        "aat": { "required": true },
    });
    assert_eq!(serde_json::to_value(&proof_type).unwrap(), expected);
    assert_eq!(
        serde_json::from_value::<ProofType>(expected).unwrap(),
        proof_type
    );
    assert_eq!(proof_type.as_byte(), 0x03);
    assert!(proof_type.is_embedding_similarity());
    assert_eq!(proof_type.action(), Some(params().action));
}

#[test]
fn proof_type_wire_encoding_without_a_challenge_returns_the_live_capture() {
    let mut p = params();
    p.challenge_hash = None;
    p.return_live_capture = true;
    let proof_type = ProofType::EmbeddingSimilarity(p);
    let expected = json!({
        "proof_type": "embedding_similarity",
        "action": params().action,
        "strictness": 2,
        "return_live_capture": true,
        "aat": { "required": true },
    });
    assert_eq!(serde_json::to_value(&proof_type).unwrap(), expected);
    assert_eq!(
        serde_json::from_value::<ProofType>(expected).unwrap(),
        proof_type
    );
}

#[test]
fn other_proof_types_do_not_serialize_embedding_similarity_params() {
    let uniqueness = serde_json::to_value(ProofType::Uniqueness { action: field(1) }).unwrap();
    assert_eq!(
        uniqueness,
        json!({ "proof_type": "uniqueness", "action": field(1) })
    );
    let session = serde_json::to_value(ProofType::Session).unwrap();
    assert_eq!(session, json!({ "proof_type": "session", "action": null }));
}

#[test]
fn proof_type_rejects_missing_or_foreign_params() {
    let valid = serde_json::to_value(ProofType::EmbeddingSimilarity(params())).unwrap();
    for required in ["action", "strictness"] {
        let mut value = valid.clone();
        value.as_object_mut().unwrap().remove(required);
        let err = serde_json::from_value::<ProofType>(value).unwrap_err();
        assert!(err.to_string().contains(required), "{required}: {err}");
    }

    for (proof_type, foreign, param) in [
        (
            json!({ "proof_type": "uniqueness", "action": field(1) }),
            "challenge_hash",
            valid["challenge_hash"].clone(),
        ),
        (
            json!({ "proof_type": "uniqueness", "action": field(1) }),
            "return_live_capture",
            json!(true),
        ),
        (
            json!({ "proof_type": "session" }),
            "aat",
            valid["aat"].clone(),
        ),
        (
            json!({ "proof_type": "uniqueness", "action": field(1) }),
            "strictness",
            json!(2),
        ),
    ] {
        let mut value = proof_type;
        value.as_object_mut().unwrap().insert(foreign.into(), param);
        let err = serde_json::from_value::<ProofType>(value).unwrap_err();
        assert!(err.to_string().contains(foreign), "{foreign}: {err}");
    }
}

#[test]
fn request_roundtrips_through_json() {
    let request = es_request();
    request.validate_proof_type().unwrap();
    let json = request.to_json().unwrap();
    assert_eq!(ProofRequest::from_json(&json).unwrap(), request);
}

#[test]
fn validate_proof_type_accepts_a_request_without_a_challenge() {
    let mut p = params();
    p.challenge_hash = None;
    request(ProofType::EmbeddingSimilarity(p), SessionRef::None)
        .validate_proof_type()
        .unwrap();
}

#[test]
fn validate_proof_type_accepts_the_selfie_check_credential() {
    let mut selfie = es_request();
    selfie.requests[0].issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
    selfie.validate_proof_type().unwrap();
}

/// A request that accepts the PoH Credential, then the Selfie Check Credential.
fn either_credential_request() -> ProofRequest {
    let mut either = es_request();
    either.requests.push(RequestItem::new(
        "selfie".into(),
        SELFIE_CHECK_ISSUER_SCHEMA_ID,
        None,
        None,
        None,
    ));
    either
}

#[test]
fn a_request_may_accept_both_credentials_and_is_answered_for_one() {
    let either = either_credential_request();
    either.validate_proof_type().unwrap();
    assert_eq!(
        ProofRequest::from_json(&either.to_json().unwrap()).unwrap(),
        either
    );

    either
        .validate_response(&response(Some(es_item())))
        .unwrap();
    let selfie_item = EmbeddingSimilarityResponseItem {
        identifier: "selfie".into(),
        issuer_schema_id: SELFIE_CHECK_ISSUER_SCHEMA_ID,
        ..es_item()
    };
    either
        .validate_response(&response(Some(selfie_item.clone())))
        .unwrap();

    // The result names the Credential of the item it answers.
    let crossed = EmbeddingSimilarityResponseItem {
        issuer_schema_id: POH_ISSUER_SCHEMA_ID,
        ..selfie_item
    };
    assert_eq!(
        either
            .validate_response(&response(Some(crossed)))
            .unwrap_err(),
        ValidationError::IssuerSchemaIdMismatch {
            expected: SELFIE_CHECK_ISSUER_SCHEMA_ID,
            got: POH_ISSUER_SCHEMA_ID,
        }
    );
    // A request for the PoH Credential alone is not answered by a Selfie Check result.
    let selfie_answer = EmbeddingSimilarityResponseItem {
        identifier: "selfie".into(),
        issuer_schema_id: SELFIE_CHECK_ISSUER_SCHEMA_ID,
        ..es_item()
    };
    assert_eq!(
        es_request()
            .validate_response(&response(Some(selfie_answer)))
            .unwrap_err(),
        ValidationError::UnexpectedCredential("selfie".into())
    );
}

#[test]
fn validate_proof_type_accepts_no_or_existing_session() {
    es_request().validate_proof_type().unwrap();
    let session_id =
        SessionId::new(field(7), action_with_prefix(OprfPrefix::SessionOprfSeed, 7)).unwrap();
    request(
        ProofType::EmbeddingSimilarity(params()),
        SessionRef::Existing(session_id),
    )
    .validate_proof_type()
    .unwrap();
}

#[test]
fn validate_proof_type_is_strict_for_embedding_similarity() {
    let invalid = |mut request: ProofRequest, attribute: &str| {
        let err = request.validate_proof_type().unwrap_err();
        assert!(
            matches!(&err, PrimitiveError::InvalidInput { attribute: a, .. } if a == attribute),
            "{attribute}: {err}"
        );
        // `from_json` runs the same check.
        request.signature = signature();
        assert!(ProofRequest::from_json(&request.to_json().unwrap()).is_err());
    };
    let with = |edit: &dyn Fn(&mut EmbeddingSimilarityParams)| {
        let mut p = params();
        edit(&mut p);
        request(ProofType::EmbeddingSimilarity(p), SessionRef::None)
    };

    for prefix in [
        OprfPrefix::Uniqueness,
        OprfPrefix::SessionOprfSeed,
        OprfPrefix::SessionAction,
    ] {
        invalid(
            with(&|p| p.action = action_with_prefix(prefix, 7)),
            "action",
        );
    }
    invalid(
        with(&|p| p.challenge_hash = Some(FieldElement::ZERO)),
        "challenge_hash",
    );
    for strictness in [0, STRICTNESS_LEVELS + 1] {
        invalid(with(&|p| p.strictness = strictness), "strictness");
    }
    invalid(
        request(ProofType::EmbeddingSimilarity(params()), SessionRef::Create),
        "session_id",
    );

    let selfie = || {
        RequestItem::new(
            "selfie".into(),
            SELFIE_CHECK_ISSUER_SCHEMA_ID,
            None,
            None,
            None,
        )
    };
    let mut three_items = es_request();
    three_items.requests.extend([selfie(), selfie()]);
    invalid(three_items, "proof_requests");
    let mut same_credential = es_request();
    same_credential.requests.push(RequestItem::new(
        "other".into(),
        POH_ISSUER_SCHEMA_ID,
        None,
        None,
        None,
    ));
    invalid(same_credential, "proof_requests");
    let mut same_identifier = es_request();
    same_identifier.requests.push(RequestItem {
        identifier: "poh".into(),
        ..selfie()
    });
    invalid(same_identifier, "proof_requests");
    let mut second_of_another_credential = es_request();
    second_of_another_credential.requests.push(RequestItem::new(
        "other".into(),
        2,
        None,
        None,
        None,
    ));
    invalid(second_of_another_credential, "issuer_schema_id");
    let mut no_items = es_request();
    no_items.requests.clear();
    invalid(no_items, "proof_requests");
    let mut constrained = es_request();
    constrained.constraints = Some(ConstraintExpr::All {
        all: vec![ConstraintNode::Type("poh".into())],
    });
    invalid(constrained, "constraints");
    let mut other_credential = es_request();
    other_credential.requests[0].issuer_schema_id = POH_ISSUER_SCHEMA_ID + 1;
    invalid(other_credential, "issuer_schema_id");
}

#[test]
fn rp_signature_digest_covers_the_action() {
    let digest = |action: FieldElement| {
        let mut p = params();
        p.action = action;
        request(ProofType::EmbeddingSimilarity(p), SessionRef::None)
            .digest_hash()
            .unwrap()
    };
    let a = action_with_prefix(OprfPrefix::EmbeddingSimilarity, 1);
    let b = action_with_prefix(OprfPrefix::EmbeddingSimilarity, 2);
    assert_eq!(digest(a), digest(a));
    assert_ne!(digest(a), digest(b));

    // The digest is that of a uniqueness request with the same action.
    let uniqueness = request(ProofType::Uniqueness { action: a }, SessionRef::None);
    assert_eq!(digest(a), uniqueness.digest_hash().unwrap());
}

#[test]
fn response_wire_encoding() {
    let value = serde_json::to_value(response(Some(es_item()))).unwrap();
    assert_eq!(value["responses"], json!([]));
    let item = &value["embedding_similarity"];
    // The ProveKit proof is one prefixed base64url string of its CBOR.
    assert_eq!(
        item["proof"]["proof"],
        "prvk1_omtuYXJnX3N0cmluZ0MBAgNlaGludHNCBAU"
    );
    assert_eq!(item["signing_key_attestation"], "0xdead");
    assert_eq!(item["proof"]["now"], 1_735_689_650);
    assert_eq!(item["issuer_schema_id"], POH_ISSUER_SCHEMA_ID);
    assert_eq!(item["proof"]["aat"]["platform"], 2);

    let decoded: ProofResponse = serde_json::from_value(value).unwrap();
    assert_eq!(decoded.embedding_similarity, Some(es_item()));
    assert_eq!(decoded.successful_credentials(), vec![POH_ISSUER_SCHEMA_ID]);

    // Without an AAT, `aat` is absent.
    let mut no_aat = es_item();
    no_aat.proof.aat = None;
    let value = serde_json::to_value(response(Some(no_aat))).unwrap();
    assert!(value["embedding_similarity"]["proof"].get("aat").is_none());
    let decoded: ProofResponse = serde_json::from_value(value).unwrap();
    assert!(decoded.embedding_similarity.unwrap().proof.aat.is_none());
}

#[test]
fn groth16_response_wire_encoding_is_unchanged() {
    let mut groth16 = response(None);
    groth16.responses = vec![groth16_item()];
    let value = serde_json::to_value(&groth16).unwrap();
    assert!(value.get("embedding_similarity").is_none());
    assert!(value["responses"][0].get("proof_type").is_none());
    let decoded: ProofResponse = serde_json::from_value(value).unwrap();
    assert!(decoded.responses[0].is_uniqueness());
    assert!(decoded.embedding_similarity.is_none());
}

#[test]
fn item_rejects_a_truncated_or_malformed_value() {
    let valid = serde_json::to_value(es_item()).unwrap();

    let mut truncated = valid.clone();
    truncated["proof"]
        .as_object_mut()
        .unwrap()
        .remove("merkle_root");
    assert!(serde_json::from_value::<EmbeddingSimilarityResponseItem>(truncated).is_err());

    let mut malformed = valid;
    malformed["proof"]["cred_pk"] = json!("0x00");
    assert!(serde_json::from_value::<EmbeddingSimilarityResponseItem>(malformed).is_err());
}

fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

#[test]
fn response_roundtrips_through_a_binary_format() {
    let es = response(Some(es_item()));
    let decoded: ProofResponse = ciborium::from_reader(cbor(&es).as_slice()).unwrap();
    assert_eq!(decoded.embedding_similarity, Some(es_item()));

    let mut groth16 = response(None);
    groth16.responses = vec![groth16_item()];
    let decoded: ProofResponse = ciborium::from_reader(cbor(&groth16).as_slice()).unwrap();
    assert!(decoded.responses[0].is_uniqueness());
    assert_eq!(decoded.responses[0].expires_at_min, 1_735_689_600);
}

/// The CBOR map of the item, with `edit` applied to its entries.
fn cbor_item_with_entries(
    edit: impl FnOnce(&mut Vec<(ciborium::Value, ciborium::Value)>),
) -> Vec<u8> {
    let mut value = ciborium::Value::serialized(&es_item()).unwrap();
    let ciborium::Value::Map(entries) = &mut value else {
        panic!("a response item is a map")
    };
    edit(entries);
    cbor(&value)
}

#[test]
fn binary_item_decodes_in_canonical_key_order() {
    let bytes = cbor_item_with_entries(|entries| {
        entries.sort_by_key(|(key, _)| {
            let key = cbor(key);
            (key.len(), key)
        });
    });
    let decoded: EmbeddingSimilarityResponseItem = ciborium::from_reader(bytes.as_slice()).unwrap();
    assert_eq!(decoded, es_item());
}

#[test]
fn binary_item_rejects_a_repeated_field() {
    let bytes = cbor_item_with_entries(|entries| {
        entries.push((
            ciborium::Value::Text("identifier".into()),
            ciborium::Value::Text("other".into()),
        ));
    });
    assert!(ciborium::from_reader::<EmbeddingSimilarityResponseItem, _>(bytes.as_slice()).is_err());
}

#[test]
fn validate_response_accepts_an_embedding_similarity_result() {
    let response = response(Some(es_item()));
    es_request().validate_response(&response).unwrap();
    assert!(response.constraints_satisfied(&ConstraintExpr::All {
        all: vec![ConstraintNode::Type("poh".into())],
    }));
}

#[test]
fn validate_response_requires_exactly_the_embedding_similarity_result() {
    assert_eq!(
        es_request().validate_response(&response(None)).unwrap_err(),
        ValidationError::MissingCredential("poh".into())
    );

    let mut with_groth16 = response(Some(es_item()));
    with_groth16.responses = vec![groth16_item()];
    assert_eq!(
        es_request().validate_response(&with_groth16).unwrap_err(),
        ValidationError::UnexpectedCredential("poh".into())
    );

    let mut item = es_item();
    item.identifier = "other".into();
    assert_eq!(
        es_request()
            .validate_response(&response(Some(item)))
            .unwrap_err(),
        ValidationError::UnexpectedCredential("other".into())
    );

    let mut item = es_item();
    item.issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
    assert_eq!(
        es_request()
            .validate_response(&response(Some(item)))
            .unwrap_err(),
        ValidationError::IssuerSchemaIdMismatch {
            expected: POH_ISSUER_SCHEMA_ID,
            got: SELFIE_CHECK_ISSUER_SCHEMA_ID,
        }
    );
}

#[test]
fn a_selfie_check_result_reports_the_selfie_check_credential() {
    let mut selfie = es_request();
    selfie.requests[0].issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
    let mut item = es_item();
    item.issuer_schema_id = SELFIE_CHECK_ISSUER_SCHEMA_ID;
    let response = response(Some(item));
    selfie.validate_response(&response).unwrap();
    assert_eq!(
        response.successful_credentials(),
        vec![SELFIE_CHECK_ISSUER_SCHEMA_ID]
    );
}

#[test]
fn validate_response_rejects_the_result_for_another_proof_type() {
    let uniqueness = request(
        ProofType::Uniqueness { action: field(42) },
        SessionRef::None,
    );
    let mut response = response(Some(es_item()));
    response.responses = vec![groth16_item()];
    assert_eq!(
        uniqueness.validate_response(&response).unwrap_err(),
        ValidationError::UnexpectedEmbeddingSimilarity
    );
}

#[test]
fn validate_response_checks_the_session() {
    let session_id =
        SessionId::new(field(7), action_with_prefix(OprfPrefix::SessionOprfSeed, 7)).unwrap();
    let other_session_id =
        SessionId::new(field(8), action_with_prefix(OprfPrefix::SessionOprfSeed, 8)).unwrap();

    // Without a session the response carries none.
    let mut with_session = response(Some(es_item()));
    with_session.session_id = Some(session_id);
    assert_eq!(
        es_request().validate_response(&with_session).unwrap_err(),
        ValidationError::UnexpectedSessionId
    );

    // With an existing session the response echoes it.
    let existing = request(
        ProofType::EmbeddingSimilarity(params()),
        SessionRef::Existing(session_id),
    );
    existing.validate_response(&with_session).unwrap();
    assert_eq!(
        existing
            .validate_response(&response(Some(es_item())))
            .unwrap_err(),
        ValidationError::SessionIdMismatch
    );
    with_session.session_id = Some(other_session_id);
    assert_eq!(
        existing.validate_response(&with_session).unwrap_err(),
        ValidationError::SessionIdMismatch
    );
}

#[test]
fn validate_response_rejects_a_request_that_is_not_valid() {
    let mut p = params();
    p.challenge_hash = Some(FieldElement::ZERO);
    let invalid = request(ProofType::EmbeddingSimilarity(p), SessionRef::None);
    let err = invalid
        .validate_response(&response(Some(es_item())))
        .unwrap_err();
    assert!(matches!(err, ValidationError::InvalidProofRequest(_)));
}

#[test]
fn rp_signature_verification_names_the_action_and_its_prefix() {
    use crate::oprf::RpSignatureVerification;

    let es = RpSignatureVerification::EmbeddingSimilarityAction {
        action: params().action,
    };
    assert_eq!(es.action(), params().action);
    assert_eq!(es.prefix(), OprfPrefix::EmbeddingSimilarity);
    assert!(es.action().has_prefix(es.prefix()));
    assert_eq!(
        serde_json::to_value(es).unwrap(),
        json!({ "embedding_similarity_action": { "action": params().action } })
    );
    assert_eq!(
        serde_json::from_value::<RpSignatureVerification>(serde_json::to_value(es).unwrap())
            .unwrap(),
        es
    );

    let uniqueness = RpSignatureVerification::UniquenessAction { action: field(1) };
    assert_eq!(uniqueness.prefix(), OprfPrefix::Uniqueness);
    assert_eq!(
        serde_json::to_value(uniqueness).unwrap(),
        json!({ "uniqueness_action": { "action": field(1) } })
    );
}
