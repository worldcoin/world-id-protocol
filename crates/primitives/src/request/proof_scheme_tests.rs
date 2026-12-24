use super::*;
use crate::ProveKitNullifierProof;
use alloy::{
    signers::{SignerSync, local::PrivateKeySigner},
    uint,
};
use k256::ecdsa::SigningKey;
use serde_json::{Value, json};

const EXPIRES_AT_MIN: u64 = 1_735_689_600;

fn request(proof_scheme: Option<RequestedProofScheme>) -> ProofRequest {
    let signer =
        PrivateKeySigner::from_signing_key(SigningKey::from_bytes(&[1u8; 32].into()).unwrap());
    ProofRequest {
        id: "req_1".into(),
        version: RequestVersion::V1,
        proof_type: ProofType::Uniqueness {
            action: FieldElement::ZERO,
        },
        session_id: SessionRef::None,
        created_at: EXPIRES_AT_MIN,
        expires_at: EXPIRES_AT_MIN,
        rp_id: RpId::new(1),
        oprf_key_id: OprfKeyId::new(uint!(1_U160)),
        signature: signer.sign_message_sync(b"test").expect("can sign"),
        nonce: FieldElement::from(1u64),
        requests: vec![RequestItem {
            identifier: "orb".into(),
            issuer_schema_id: 1,
            signal: None,
            genesis_issued_at_min: None,
            expires_at_min: None,
        }],
        constraints: None,
        proof_scheme,
    }
}

fn response(proof: impl Into<ProofPayload>) -> ProofResponse {
    ProofResponse {
        embedding_similarity: None,
        id: "req_1".into(),
        version: RequestVersion::V1,
        session_id: None,
        error: None,
        responses: vec![ResponseItem::new_uniqueness(
            "orb".into(),
            1,
            proof,
            Nullifier::from(FieldElement::from(1001u64)),
            EXPIRES_AT_MIN,
        )],
    }
}

fn groth16_envelope() -> ProofEnvelope {
    ProofEnvelope::groth16(&ZeroKnowledgeProof::default())
}

fn item_json(response: &ProofResponse) -> Value {
    serde_json::to_value(&response.responses[0]).unwrap()
}

fn request_json_with(proof_scheme: Value) -> String {
    let mut json = serde_json::to_value(request(None)).unwrap();
    json["proof_scheme"] = proof_scheme;
    json.to_string()
}

#[test]
fn request_without_proof_scheme_omits_the_member() {
    let json = serde_json::to_value(request(None)).unwrap();
    assert!(json.get("proof_scheme").is_none());

    let parsed = ProofRequest::from_json(&json.to_string()).unwrap();
    assert_eq!(parsed.proof_scheme, None);
}

#[test]
fn request_proof_scheme_round_trips_as_a_string() {
    let json = serde_json::to_value(request(Some(ProofScheme::Groth16.into()))).unwrap();
    assert_eq!(json["proof_scheme"], "groth16");

    let parsed = ProofRequest::from_json(&json.to_string()).unwrap();
    assert_eq!(
        parsed.proof_scheme.unwrap().scheme(),
        Some(ProofScheme::Groth16)
    );
}

#[test]
fn request_keeps_an_unknown_proof_scheme_name() {
    let parsed = ProofRequest::from_json(&request_json_with(json!("stark9"))).unwrap();

    let proof_scheme = parsed.proof_scheme.unwrap();
    assert_eq!(proof_scheme, RequestedProofScheme::Name("stark9".into()));
    assert_eq!(proof_scheme.scheme(), None);
}

#[test]
fn request_parses_a_proof_scheme_that_is_not_a_string() {
    for value in [
        json!(null),
        json!(1),
        json!(-1),
        json!(1.5),
        json!(true),
        json!(["groth16"]),
        json!({"name": "groth16"}),
    ] {
        let parsed = ProofRequest::from_json(&request_json_with(value.clone())).unwrap();
        assert_eq!(
            parsed.proof_scheme,
            Some(RequestedProofScheme::NotAString),
            "{value}"
        );
    }
}

#[test]
fn proof_scheme_is_not_signed() {
    assert_eq!(
        request(None).digest_hash().unwrap(),
        request(Some(ProofScheme::Groth16.into()))
            .digest_hash()
            .unwrap()
    );
}

#[test]
fn item_serializes_exactly_one_proof_member() {
    let plain = item_json(&response(ZeroKnowledgeProof::default()));
    assert!(plain["proof"].is_string());
    assert!(plain.get("proof_envelope").is_none());

    let enveloped = item_json(&response(groth16_envelope()));
    assert!(enveloped.get("proof").is_none());
    assert_eq!(enveloped["proof_envelope"]["proof_scheme"], "groth16");
    assert_eq!(enveloped["proof_envelope"]["data"], plain["proof"]);
    assert_eq!(enveloped["proof_envelope"].as_object().unwrap().len(), 2);
}

#[test]
fn item_round_trips_through_json_and_cbor() {
    for response in [
        response(ZeroKnowledgeProof::default()),
        response(groth16_envelope()),
    ] {
        let item = &response.responses[0];

        let from_json: ResponseItem = serde_json::from_value(item_json(&response)).unwrap();
        assert_eq!(from_json.proof, item.proof);

        let mut cbor = Vec::new();
        ciborium::into_writer(item, &mut cbor).unwrap();
        let from_cbor: ResponseItem = ciborium::from_reader(cbor.as_slice()).unwrap();
        assert_eq!(from_cbor.proof, item.proof);
    }
}

#[test]
fn item_rejects_both_proof_members() {
    let mut json = item_json(&response(ZeroKnowledgeProof::default()));
    json["proof_envelope"] = serde_json::to_value(groth16_envelope()).unwrap();

    assert!(serde_json::from_value::<ResponseItem>(json).is_err());
}

#[test]
fn item_rejects_no_proof_member() {
    let mut json = item_json(&response(ZeroKnowledgeProof::default()));
    json.as_object_mut().unwrap().remove("proof");

    assert!(serde_json::from_value::<ResponseItem>(json).is_err());
}

#[test]
fn item_rejects_an_envelope_that_is_not_two_strings() {
    let envelopes = [
        json!({"proof_scheme": "groth16"}),
        json!({"data": "00"}),
        json!({"proof_scheme": "groth16", "data": "00", "extra": "x"}),
        json!({"proof_scheme": 1, "data": "00"}),
        json!({"proof_scheme": "groth16", "data": ["00"]}),
        json!({"proof_scheme": "groth16", "data": null}),
        json!("groth16"),
        json!(null),
    ];
    for envelope in envelopes {
        let mut json = item_json(&response(groth16_envelope()));
        json["proof_envelope"] = envelope.clone();

        assert!(
            serde_json::from_value::<ResponseItem>(json).is_err(),
            "{envelope}"
        );
    }
}

/// `null` is a value, so it does not make a member absent.
#[test]
fn a_null_proof_member_beside_the_other_member_is_rejected() {
    let mut with_null_envelope = item_json(&response(ProofPayload::Proof(
        ZeroKnowledgeProof::default(),
    )));
    with_null_envelope["proof_envelope"] = json!(null);
    assert!(serde_json::from_value::<ResponseItem>(with_null_envelope).is_err());

    let mut with_null_proof = item_json(&response(groth16_envelope()));
    with_null_proof["proof"] = json!(null);
    assert!(serde_json::from_value::<ResponseItem>(with_null_proof).is_err());
}

#[test]
fn groth16_envelope_decodes_to_the_proof() {
    let proof = ZeroKnowledgeProof::default();

    assert_eq!(groth16_envelope().to_groth16().unwrap(), proof);
    assert_eq!(
        ProofPayload::from(groth16_envelope()).to_groth16().unwrap(),
        proof
    );
}

#[test]
fn groth16_decoding_checks_the_scheme_before_the_data() {
    let envelope = ProofEnvelope {
        proof_scheme: "stark9".into(),
        data: "not hex".into(),
    };

    assert!(matches!(
        envelope.to_groth16(),
        Err(PrimitiveError::InvalidInput { .. })
    ));
}

#[test]
fn groth16_decoding_rejects_malformed_data() {
    for data in ["", "zz", "00", &"00".repeat(161)] {
        let envelope = ProofEnvelope {
            proof_scheme: "groth16".into(),
            data: data.into(),
        };

        assert!(
            matches!(
                envelope.to_groth16(),
                Err(PrimitiveError::Deserialization(_))
            ),
            "{data}"
        );
    }
}

fn provekit_proof() -> ProveKitNullifierProof {
    ProveKitNullifierProof {
        proof: provekit_common::WhirR1CSProof {
            narg_string: vec![1, 2, 3],
            hints: vec![0xff; 4],
            #[cfg(debug_assertions)]
            pattern: vec![],
        },
        merkle_root: FieldElement::from(42u64),
    }
}

#[test]
fn proof_scheme_names_round_trip() {
    for scheme in [ProofScheme::Groth16, ProofScheme::ProveKit] {
        assert_eq!(ProofScheme::from_name(scheme.name()), Some(scheme));
    }
    assert_eq!(ProofScheme::ProveKit.name(), "provekit");
    assert_eq!(ProofScheme::from_name("ProveKit"), None);
}

#[test]
fn provekit_envelope_carries_the_prvk1_string_and_decodes() {
    let proof = provekit_proof();
    let envelope = ProofEnvelope::provekit(&proof).unwrap();

    assert_eq!(envelope.proof_scheme, "provekit");
    assert_eq!(serde_json::to_value(&proof).unwrap(), envelope.data);
    assert!(envelope.data.starts_with("prvk1_"));
    assert_eq!(envelope.to_provekit().unwrap(), proof);
}

#[test]
fn provekit_decoding_checks_the_scheme_before_the_data() {
    assert!(matches!(
        groth16_envelope().to_provekit(),
        Err(PrimitiveError::InvalidInput { .. })
    ));
    assert!(matches!(
        ProofEnvelope::provekit(&provekit_proof())
            .unwrap()
            .to_groth16(),
        Err(PrimitiveError::InvalidInput { .. })
    ));
}

#[test]
fn provekit_decoding_rejects_malformed_data() {
    let valid = ProofEnvelope::provekit(&provekit_proof()).unwrap().data;
    for data in [
        "",
        "prvk1_",
        "prvk1_not base64!",
        valid.trim_start_matches("prvk1_"),
        &valid.replace("prvk1_", "prvk2_"),
        &valid[..valid.len() - 4],
        &hex::encode(ZeroKnowledgeProof::default().to_compressed_bytes()),
    ] {
        let envelope = ProofEnvelope {
            proof_scheme: "provekit".into(),
            data: data.into(),
        };

        assert!(
            matches!(
                envelope.to_provekit(),
                Err(PrimitiveError::Deserialization(_))
            ),
            "{data}"
        );
    }
}

#[test]
fn validate_response_accepts_the_requested_member() {
    request(None)
        .validate_response(&response(ZeroKnowledgeProof::default()))
        .unwrap();
    request(Some(ProofScheme::Groth16.into()))
        .validate_response(&response(groth16_envelope()))
        .unwrap();
    request(Some(ProofScheme::ProveKit.into()))
        .validate_response(&response(
            ProofEnvelope::provekit(&provekit_proof()).unwrap(),
        ))
        .unwrap();
}

#[test]
fn validate_response_rejects_a_groth16_answer_to_a_provekit_request() {
    let err = request(Some(ProofScheme::ProveKit.into()))
        .validate_response(&response(groth16_envelope()))
        .unwrap_err();

    assert!(matches!(err, ValidationError::ProofSchemeMismatch { .. }));
}

#[test]
fn validate_response_rejects_an_envelope_nobody_asked_for() {
    let err = request(None)
        .validate_response(&response(groth16_envelope()))
        .unwrap_err();

    assert!(matches!(err, ValidationError::UnexpectedProofEnvelope(id) if id == "orb"));
}

#[test]
fn validate_response_rejects_proof_when_a_scheme_was_named() {
    let err = request(Some(ProofScheme::Groth16.into()))
        .validate_response(&response(ZeroKnowledgeProof::default()))
        .unwrap_err();

    assert!(matches!(err, ValidationError::MissingProofEnvelope(id) if id == "orb"));
}

#[test]
fn validate_response_rejects_another_scheme_without_decoding_data() {
    let envelope = ProofEnvelope {
        proof_scheme: "groth16".into(),
        data: "not hex".into(),
    };
    let err = request(Some(RequestedProofScheme::Name("stark9".into())))
        .validate_response(&response(envelope))
        .unwrap_err();

    assert!(matches!(
        err,
        ValidationError::ProofSchemeMismatch { requested, got, .. }
            if requested == "stark9" && got == "groth16"
    ));
}

#[test]
fn validate_response_rejects_a_scheme_that_is_not_a_string() {
    let err = request(Some(RequestedProofScheme::NotAString))
        .validate_response(&response(groth16_envelope()))
        .unwrap_err();

    assert!(matches!(err, ValidationError::InvalidProofRequest(_)));
}
