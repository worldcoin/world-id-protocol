use super::*;
use serde_json::{Value, json};
use test_case::test_case;

const NULLIFIER: &str = "nil_0000000000000000000000000000000000000000000000000000000000000005";

fn groth16_item_json() -> String {
    let proof = "0".repeat(320);
    format!(
        r#"{{"identifier":"orb","issuer_schema_id":100,"proof":"{proof}","nullifier":"{NULLIFIER}","expires_at_min":1725381192}}"#
    )
}

fn provekit_proof() -> ProveKitNullifierProof {
    ProveKitNullifierProof {
        proof: provekit_common::WhirR1CSProof {
            narg_string: vec![0xde, 0xad],
            hints: vec![0xbe, 0xef],
            #[cfg(debug_assertions)]
            pattern: vec![],
        },
        merkle_root: FieldElement::from(42u64),
    }
}

fn provekit_uniqueness_item() -> ResponseItem {
    ResponseItem::new_uniqueness(
        "orb".to_string(),
        100,
        provekit_proof(),
        FieldElement::from(5u64).into(),
        1_725_381_192,
    )
}

fn provekit_session_item() -> ResponseItem {
    let prefix = ruint::aliases::U256::from(OprfPrefix::SessionAction as u8) << 248;
    let action = FieldElement::try_from(prefix | ruint::aliases::U256::from(42))
        .expect("test value fits in field");
    ResponseItem::new_session(
        "orb".to_string(),
        100,
        provekit_proof(),
        SessionNullifier::new(FieldElement::from(5u64), action).expect("valid nullifier"),
        1_725_381_192,
    )
}

fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
    let mut bytes = Vec::new();
    ciborium::into_writer(value, &mut bytes).unwrap();
    bytes
}

#[test]
fn groth16_item_keeps_its_wire_form() {
    let json = groth16_item_json();

    let item: ResponseItem = serde_json::from_str(&json).unwrap();

    assert_eq!(
        item.proof,
        ResponseProof::Groth16(ZeroKnowledgeProof::default())
    );
    assert_eq!(serde_json::to_string(&item).unwrap(), json);
}

#[test]
fn provekit_item_carries_its_proof_under_provekit_proof() {
    let value = serde_json::to_value(provekit_uniqueness_item()).unwrap();

    assert!(value.get("proof").is_none());
    assert!(value["provekit_proof"]["proof"]["narg_string"].is_string());
    assert!(value["provekit_proof"]["merkle_root"].is_string());
}

#[test]
fn provekit_items_round_trip_in_json() {
    for item in [provekit_uniqueness_item(), provekit_session_item()] {
        let json = serde_json::to_string(&item).unwrap();

        let parsed: ResponseItem = serde_json::from_str(&json).unwrap();

        assert_eq!(parsed.proof.as_provekit(), Some(&provekit_proof()));
        assert_eq!(parsed.is_session(), item.is_session());
        assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
    }
}

#[test]
fn response_with_both_proof_systems_round_trips() {
    let groth16: ResponseItem = serde_json::from_str(&groth16_item_json()).unwrap();
    let response = ProofResponse {
        id: "req_18c0f7f03e7d".to_string(),
        version: RequestVersion::V1,
        session_id: None,
        error: None,
        responses: vec![groth16, provekit_uniqueness_item()],
        embedding_similarity: None,
    };
    let json = serde_json::to_string(&response).unwrap();

    let parsed = ProofResponse::from_json(&json).unwrap();

    assert!(parsed.responses[0].proof.as_groth16().is_some());
    assert_eq!(
        parsed.responses[1].proof.as_provekit(),
        Some(&provekit_proof())
    );
    assert_eq!(serde_json::to_string(&parsed).unwrap(), json);
}

#[test]
fn groth16_proof_is_a_byte_string_in_cbor() {
    let item: ResponseItem = serde_json::from_str(&groth16_item_json()).unwrap();

    let value: ciborium::Value = ciborium::from_reader(cbor(&item).as_slice()).unwrap();

    let proof = value
        .as_map()
        .unwrap()
        .iter()
        .find(|(key, _)| key.as_text() == Some("proof"))
        .map(|(_, proof)| proof);
    assert_eq!(proof, Some(&ciborium::Value::Bytes(vec![0; 160])));
}

#[test]
fn both_proof_systems_round_trip_in_cbor() {
    let groth16: ResponseItem = serde_json::from_str(&groth16_item_json()).unwrap();
    for item in [groth16, provekit_uniqueness_item(), provekit_session_item()] {
        let decoded: ResponseItem = ciborium::from_reader(cbor(&item).as_slice()).unwrap();

        assert_eq!(decoded.proof, item.proof);
        assert_eq!(decoded.is_session(), item.is_session());
    }
}

#[test_case(|item| { item.remove("proof"); }; "no proof")]
#[test_case(|item| { item.insert("provekit_proof".into(), provekit_proof_json()); }; "both proofs")]
#[test_case(|item| { item.insert("proof".into(), provekit_proof_json()); }; "provekit proof under proof")]
#[test_case(|item| {
    let proof = item.remove("proof").unwrap();
    item.insert("provekit_proof".into(), proof);
}; "groth16 proof under provekit_proof")]
#[test_case(|item| { item.insert("provekit_proof".into(), Value::Null); item.remove("proof"); }; "null provekit proof")]
fn malformed_proofs_are_rejected(edit: fn(&mut serde_json::Map<String, Value>)) {
    let mut item: Value = serde_json::from_str(&groth16_item_json()).unwrap();
    edit(item.as_object_mut().unwrap());

    assert!(serde_json::from_value::<ResponseItem>(item).is_err());
}

fn provekit_proof_json() -> Value {
    json!(provekit_proof())
}
