use super::*;
use alloy_primitives::{Bytes, hex};
use serde_json::{Value, json};
use test_case::test_case;

const PROOF: &str = "00000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000004000000000000000000000000000000000000000000000000000000000000000400000000000000000000000000000000000000000000000000000000000000000";
const NULLIFIER: &str = "nil_00000000000000000000000000000000000000000000000000000000000003e9";
/// 129 bytes: a 32-byte statement hash, a 32-byte proof hash and a 65-byte signature.
const EVIDENCE: &str = "0x9c22ff5f21f0b81b113e63f7db6da94fedef11b2119b4088b89664fb9a3cb6583a6eb0790f39ac87c94f3856b2dd2c5d110e6811602261a9a923d3bb23adc8b7f39fd6e51aad88f6f4ce6ab8827279cfffb92266a0b3c1e4f0d5e7a9b2c4d6e8f0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde1c";

fn uniqueness_item_json() -> String {
    format!(
        r#"{{"identifier":"orb","issuer_schema_id":100,"proof":"{PROOF}","nullifier":"{NULLIFIER}","expires_at_min":1725381192}}"#
    )
}

fn nitro_attestation_json() -> String {
    format!(r#"{{"type":"nitro-provekit-v1","data":"{EVIDENCE}"}}"#)
}

fn with_attestations(item_json: &str, attestations: &str) -> String {
    let item_json = item_json.strip_suffix('}').expect("a JSON object");
    format!(r#"{item_json},"attestations":{attestations}}}"#)
}

fn session_item() -> ResponseItem {
    let prefix = ruint::aliases::U256::from(OprfPrefix::SessionAction as u8) << 248;
    let action = FieldElement::try_from(prefix | ruint::aliases::U256::from(42))
        .expect("test value fits in field");
    ResponseItem::new_session(
        "orb".to_string(),
        100,
        ZeroKnowledgeProof::default(),
        SessionNullifier::new(FieldElement::from(1001u64), action).expect("valid nullifier"),
        1_725_381_192,
    )
}

#[test]
fn item_without_attestations_keeps_its_serialized_form() {
    let json = uniqueness_item_json();

    let item: ResponseItem = serde_json::from_str(&json).unwrap();

    assert!(item.attestations.is_empty());
    assert_eq!(serde_json::to_string(&item).unwrap(), json);
}

#[test]
fn empty_attestations_are_read_as_none_and_omitted() {
    let json = with_attestations(&uniqueness_item_json(), "[]");

    let item: ResponseItem = serde_json::from_str(&json).unwrap();

    assert!(item.attestations.is_empty());
    assert_eq!(
        serde_json::to_string(&item).unwrap(),
        uniqueness_item_json()
    );
}

#[test]
fn attestations_round_trip_in_order_including_an_unknown_type() {
    let json = with_attestations(
        &uniqueness_item_json(),
        &format!(
            r#"[{},{{"type":"sgx-provekit-v7","data":"0x"}},{{"type":"","data":"0x00ff"}}]"#,
            nitro_attestation_json()
        ),
    );

    let item: ResponseItem = serde_json::from_str(&json).unwrap();

    assert_eq!(
        item.attestations,
        vec![
            Attestation {
                kind: Attestation::NITRO_PROVEKIT_V1.to_string(),
                data: hex::decode(EVIDENCE).unwrap().into(),
            },
            Attestation {
                kind: "sgx-provekit-v7".to_string(),
                data: Bytes::new(),
            },
            Attestation {
                kind: String::new(),
                data: vec![0x00, 0xff].into(),
            },
        ]
    );
    assert_eq!(item.attestations[0].data.len(), 129);
    assert_eq!(serde_json::to_string(&item).unwrap(), json);
}

#[test]
fn session_item_carries_attestations() {
    let mut item = session_item();
    let without_attestations = serde_json::to_string(&item).unwrap();
    item.attestations = vec![Attestation {
        kind: Attestation::NITRO_PROVEKIT_V1.to_string(),
        data: hex::decode(EVIDENCE).unwrap().into(),
    }];

    let json = serde_json::to_string(&item).unwrap();

    assert_eq!(
        json,
        with_attestations(
            &without_attestations,
            &format!("[{}]", nitro_attestation_json())
        )
    );
    let parsed: ResponseItem = serde_json::from_str(&json).unwrap();
    assert!(parsed.is_session());
    assert_eq!(parsed.attestations, item.attestations);
}

#[test]
fn response_carries_attestations_per_item() {
    let attested = with_attestations(
        &uniqueness_item_json(),
        &format!("[{}]", nitro_attestation_json()),
    );
    let json = format!(
        r#"{{"id":"req_18c0f7f03e7d","version":1,"responses":[{attested},{}]}}"#,
        uniqueness_item_json().replace("\"orb\"", "\"document\"")
    );

    let response = ProofResponse::from_json(&json).unwrap();

    assert_eq!(response.responses[0].attestations.len(), 1);
    assert!(response.responses[1].attestations.is_empty());
    assert_eq!(serde_json::to_string(&response).unwrap(), json);
}

#[test_case(json!([{ "type": "nitro-provekit-v1", "data": "0xzz" }]); "data is not hex")]
#[test_case(json!([{ "type": "nitro-provekit-v1", "data": "0xabc" }]); "data has an odd number of digits")]
#[test_case(json!([{ "type": "nitro-provekit-v1", "data": "abcd" }]); "data has no 0x prefix")]
#[test_case(json!([{ "type": "nitro-provekit-v1", "data": "0Xabcd" }]); "data has an uppercase prefix")]
#[test_case(json!([{ "type": "nitro-provekit-v1", "data": [1, 2] }]); "data is an array")]
#[test_case(json!([{ "type": "nitro-provekit-v1", "data": null }]); "data is null")]
#[test_case(json!([{ "type": "nitro-provekit-v1" }]); "data is missing")]
#[test_case(json!([{ "data": "0x00" }]); "type is missing")]
#[test_case(json!([{ "type": 1, "data": "0x00" }]); "type is not a string")]
#[test_case(json!({ "type": "nitro-provekit-v1", "data": "0x00" }); "attestations is not an array")]
#[test_case(json!(null); "attestations is null")]
fn malformed_attestations_are_rejected(attestations: Value) {
    let json = with_attestations(&uniqueness_item_json(), &attestations.to_string());

    assert!(serde_json::from_str::<ResponseItem>(&json).is_err());
}

#[test]
fn rewriting_an_entry_keeps_its_bytes_but_not_its_spelling() {
    let json = with_attestations(
        &uniqueness_item_json(),
        r#"[{"note":"dropped","data":"0xC0fFeE","type":"future-v2"}]"#,
    );

    let item: ResponseItem = serde_json::from_str(&json).unwrap();

    assert_eq!(
        serde_json::to_string(&item).unwrap(),
        with_attestations(
            &uniqueness_item_json(),
            r#"[{"type":"future-v2","data":"0xc0ffee"}]"#
        )
    );
}

#[test]
fn binary_format_carries_data_as_a_byte_string() {
    let mut item = session_item();
    item.attestations = vec![Attestation {
        kind: Attestation::NITRO_PROVEKIT_V1.to_string(),
        data: vec![0xc0, 0xff, 0xee].into(),
    }];

    let mut encoded = Vec::new();
    ciborium::into_writer(&item, &mut encoded).unwrap();

    let entry = ciborium::Value::serialized(&item.attestations[0]).unwrap();
    assert_eq!(
        entry,
        ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("type".into()),
                ciborium::Value::Text("nitro-provekit-v1".into())
            ),
            (
                ciborium::Value::Text("data".into()),
                ciborium::Value::Bytes(vec![0xc0, 0xff, 0xee])
            ),
        ])
    );
    let decoded: ResponseItem = ciborium::from_reader(encoded.as_slice()).unwrap();
    assert_eq!(decoded.attestations, item.attestations);
}

#[test]
fn binary_format_rejects_data_as_an_array_of_integers() {
    let entry = ciborium::Value::Map(vec![
        (
            ciborium::Value::Text("type".into()),
            ciborium::Value::Text("nitro-provekit-v1".into()),
        ),
        (
            ciborium::Value::Text("data".into()),
            ciborium::Value::Array(vec![0xc0.into(), 0xff.into(), 0xee.into()]),
        ),
    ]);
    let mut encoded = Vec::new();
    ciborium::into_writer(&entry, &mut encoded).unwrap();

    assert!(ciborium::from_reader::<Attestation, _>(encoded.as_slice()).is_err());
}
