use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
};

use alloy::{
    providers::{MULTICALL3_ADDRESS, ProviderBuilder, bindings::IMulticall3},
    sol_types::{SolCall, SolError, SolValue},
};
use axum::{Router, body::Body, response::IntoResponse, routing::post};
use metrics_util::debugging::{DebugValue, DebuggingRecorder};
use serde_json::{Value, json};
use tower::ServiceExt as _;
use world_id_primitives::SessionNullifier;
use world_id_proof::{
    EmbeddingSimilarityProver, EmbeddingSimilarityVerifier, OprfNullifierVerifier, OwnershipProver,
    OwnershipVerifier,
    artifacts::{
        ZkArtifactError, ZkArtifactSourceExt as _, dummy::DummyZkArtifactSource,
        embedded::EmbeddedZkArtifacts,
    },
    nullifier_proof::CircomGroth16Material,
};
use world_id_registries::world_id_verifier::WorldIdVerifier;

use super::*;

/// A real Noir OPRF Nullifier Proof with its public inputs and registry keys, written by
/// `world-id-proof`'s `write_indexer_fixture` test.
const FIXTURE: &str = include_str!("uniqueness_fixture.json");

/// Accepts proofs whose `expires_at_min` is up to an hour before the block timestamp.
const THRESHOLD: u64 = 60 * 60;

fn registries() -> Registries {
    Registries {
        world_id: Address::repeat_byte(4),
        issuer: Address::repeat_byte(2),
        oprf_key: Address::repeat_byte(3),
    }
}

/// What the mocked contracts return.
#[derive(Clone)]
struct Chain {
    /// The registries the verifier points at; calls to any other address revert.
    registries: Registries,
    valid_root: bool,
    cred_pk: [U256; 2],
    oprf_pk: Result<[U256; 2], Vec<u8>>,
    threshold: U256,
    timestamp: U256,
    /// Point the verifier at a new OPRF key registry on every RPC call.
    keeps_moving: bool,
    /// Answer every call with a JSON-RPC transport error.
    unavailable: bool,
}

impl Chain {
    fn matching_fixture() -> Self {
        let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
        let point = |name: &str| {
            [0, 1].map(|i| fixture[name][i].as_str().unwrap().parse::<U256>().unwrap())
        };
        Self {
            registries: registries(),
            valid_root: true,
            cred_pk: point("cred_pk"),
            oprf_pk: Ok(point("oprf_pk")),
            threshold: U256::from(THRESHOLD),
            timestamp: U256::from(fixture_request().expires_at_min),
            keeps_moving: false,
            unavailable: false,
        }
    }
}

struct Mock {
    provekit: ProveKitVerifier,
    registry: WorldIdRegistry::WorldIdRegistryInstance<DynProvider>,
    verifier: WorldIdVerifierInstance<DynProvider>,
    rpc_calls: Arc<AtomicUsize>,
    /// Holds the trees of the routers built from this mock.
    trees: tempfile::TempDir,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// A JSON-RPC endpoint that runs Multicall3 `aggregate3` calls against the mocked contracts.
async fn mock(chain: Chain, slots: usize) -> Mock {
    let rpc_calls = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&rpc_calls);
    let router = Router::new().route(
        "/",
        post(move |Json(req): Json<Value>| {
            let mut chain = chain.clone();
            let call = counter.fetch_add(1, Ordering::SeqCst);
            if chain.keeps_moving {
                chain.registries.oprf_key = Address::repeat_byte(10 + u8::try_from(call).unwrap());
            }
            async move {
                assert_eq!(req["method"], "eth_call");
                let mut response = answer(&chain, &req["params"][0]);
                response["jsonrpc"] = json!("2.0");
                response["id"] = req["id"].clone();
                Json(response)
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
    let provider = ProviderBuilder::new()
        .connect_http(format!("http://{addr}").parse().unwrap())
        .erased();
    Mock {
        provekit: ProveKitVerifier {
            artifacts: Arc::new(EmbeddedZkArtifacts.cached()),
            registries: Arc::new(RwLock::new(registries())),
            slots: Arc::new(Semaphore::new(slots)),
        },
        registry: WorldIdRegistry::new(registries().world_id, provider.clone()),
        verifier: WorldIdVerifier::new(VERIFIER, provider),
        rpc_calls,
        trees: tempfile::tempdir().unwrap(),
        task,
    }
}

const VERIFIER: Address = Address::repeat_byte(1);

fn answer(chain: &Chain, call: &Value) -> Value {
    if chain.unavailable {
        return json!({"error": {"code": -32603, "message": "upstream unavailable"}});
    }
    let to: Address = call["to"].as_str().unwrap().parse().unwrap();
    assert_eq!(to, MULTICALL3_ADDRESS);
    let input = call.get("input").or_else(|| call.get("data")).unwrap();
    let input = hex::decode(input.as_str().unwrap().trim_start_matches("0x")).unwrap();
    let calls = IMulticall3::aggregate3Call::abi_decode(&input)
        .unwrap()
        .calls;
    let results: Vec<IMulticall3::Result> = calls
        .iter()
        .map(|call| {
            let (success, data) = match inner(chain, call.target, &call.callData) {
                Ok(data) => (true, data),
                Err(revert) => (false, revert),
            };
            IMulticall3::Result {
                success,
                returnData: data.into(),
            }
        })
        .collect();
    let output = IMulticall3::aggregate3Call::abi_encode_returns(&results);
    json!({"result": format!("0x{}", hex::encode(output))})
}

/// One call inside `aggregate3`: its return data, or its revert data. Asserts that the calls that
/// take arguments read the fixture request's state.
fn inner(chain: &Chain, target: Address, input: &[u8]) -> Result<Vec<u8>, Vec<u8>> {
    let req = fixture_request();
    let selector: [u8; 4] = input[..4].try_into().unwrap();
    let at = |address: Address| {
        if target == address {
            Ok(())
        } else {
            Err(Vec::new())
        }
    };
    match selector {
        WorldIdVerifier::getWorldIDRegistryCall::SELECTOR => {
            at(VERIFIER).map(|()| chain.registries.world_id.abi_encode())
        }
        WorldIdVerifier::getCredentialSchemaIssuerRegistryCall::SELECTOR => {
            at(VERIFIER).map(|()| chain.registries.issuer.abi_encode())
        }
        WorldIdVerifier::getOprfKeyRegistryCall::SELECTOR => {
            at(VERIFIER).map(|()| chain.registries.oprf_key.abi_encode())
        }
        WorldIdVerifier::getMinExpirationThresholdCall::SELECTOR => {
            at(VERIFIER).map(|()| chain.threshold.abi_encode())
        }
        WorldIdRegistry::isValidRootCall::SELECTOR => {
            let call = WorldIdRegistry::isValidRootCall::abi_decode(input).unwrap();
            assert_eq!(call.root, req.merkle_root);
            at(chain.registries.world_id).map(|()| chain.valid_root.abi_encode())
        }
        CredentialSchemaIssuerRegistry::issuerSchemaIdToPubkeyCall::SELECTOR => {
            let call =
                CredentialSchemaIssuerRegistry::issuerSchemaIdToPubkeyCall::abi_decode(input)
                    .unwrap();
            assert_eq!(call.issuerSchemaId, req.issuer_schema_id);
            at(chain.registries.issuer).map(|()| chain.cred_pk.abi_encode())
        }
        OprfKeyRegistry::getOprfPublicKeyCall::SELECTOR => {
            let call = OprfKeyRegistry::getOprfPublicKeyCall::abi_decode(input).unwrap();
            assert_eq!(call.oprfKeyId, U160::from(req.rp_id));
            at(chain.registries.oprf_key)?;
            chain.oprf_pk.clone().map(|point| point.abi_encode())
        }
        IMulticall3::getCurrentBlockTimestampCall::SELECTOR => {
            at(MULTICALL3_ADDRESS).map(|()| chain.timestamp.abi_encode())
        }
        other => panic!("unexpected call {}", hex::encode(other)),
    }
}

fn fixture_request() -> IndexerProveKitVerifyRequest {
    let fixture: Value = serde_json::from_str(FIXTURE).unwrap();
    serde_json::from_value(fixture["request"].clone()).unwrap()
}

async fn run(chain: Chain, req: IndexerProveKitVerifyRequest) -> Result<(), (StatusCode, Value)> {
    let mock = mock(chain, 1).await;
    match verify(&mock.provekit, &mock.verifier, req).await {
        Ok(response) => {
            assert!(response.0.valid);
            Ok(())
        }
        Err(error) => Err(into_parts(error).await),
    }
}

async fn into_parts(error: IndexerErrorResponse) -> (StatusCode, Value) {
    let response = error.into_response();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 4096)
        .await
        .unwrap();
    (status, serde_json::from_slice(&body).unwrap())
}

fn assert_rejected(result: Result<(), (StatusCode, Value)>, message: &str) {
    let (status, body) = result.expect_err("the request must be rejected");
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "invalid_proof");
    assert_eq!(body["message"], message);
}

/// ProveKit asserts in debug builds on a proof without its transcript pattern, as every proof
/// lacks after serialization, so there verification panics into a 500; the indexer runs in release.
fn assert_verified(result: Result<(), (StatusCode, Value)>, accepted: bool) {
    if cfg!(debug_assertions) {
        let (status, _) = result.expect_err("debug builds cannot verify a deserialized proof");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    } else if accepted {
        result.unwrap();
    } else {
        assert_rejected(result, "Invalid zero-knowledge proof");
    }
}

#[tokio::test]
async fn verifies_a_real_proof() {
    assert_verified(
        run(Chain::matching_fixture(), fixture_request()).await,
        true,
    );
}

#[tokio::test]
async fn rejects_a_proof_whose_public_inputs_differ() {
    let mut req = fixture_request();
    req.signal_hash += U256::from(1);
    assert_verified(run(Chain::matching_fixture(), req).await, false);

    let mut req = fixture_request();
    req.proof.narg_string[0] ^= 1;
    assert_verified(run(Chain::matching_fixture(), req).await, false);

    let mut chain = Chain::matching_fixture();
    chain.oprf_pk = Ok(chain.cred_pk);
    assert_verified(run(chain, fixture_request()).await, false);
}

#[tokio::test]
async fn rejects_untrusted_onchain_state() {
    let mut chain = Chain::matching_fixture();
    chain.valid_root = false;
    assert_rejected(
        run(chain, fixture_request()).await,
        "Merkle root is not valid",
    );

    for cred_pk in [
        [U256::ZERO; 2],
        [U256::ZERO, U256::from(1)],
        [U256::from(1), U256::ZERO],
    ] {
        let mut chain = Chain::matching_fixture();
        chain.cred_pk = cred_pk;
        assert_rejected(
            run(chain, fixture_request()).await,
            "Issuer schema is not registered",
        );
    }

    for (revert, message) in [
        (
            UnknownId { id: U160::from(1) }.abi_encode(),
            "RP OPRF key is not available",
        ),
        (
            DeletedId { id: U160::from(1) }.abi_encode(),
            "RP OPRF key has been deleted",
        ),
    ] {
        let mut chain = Chain::matching_fixture();
        chain.oprf_pk = Err(revert);
        assert_rejected(run(chain, fixture_request()).await, message);
    }

    let mut chain = Chain::matching_fixture();
    chain.timestamp += U256::from(THRESHOLD + 1);
    assert_rejected(
        run(chain, fixture_request()).await,
        "Credential expiration lower bound is too old",
    );
}

#[tokio::test]
async fn follows_the_verifier_to_new_registries() {
    let mut chain = Chain::matching_fixture();
    chain.registries.oprf_key = Address::repeat_byte(9);
    let moved = chain.registries;
    let mock = mock(chain, 1).await;
    let req = fixture_request();
    let claimed = ClaimedInputs::try_from(&req).unwrap();
    check_onchain_state(&mock.provekit, &mock.verifier, &req, claimed)
        .await
        .unwrap();
    assert_eq!(*mock.provekit.registries.read().unwrap(), moved);
    assert_eq!(mock.rpc_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn gives_up_on_registries_that_keep_moving() {
    let mut chain = Chain::matching_fixture();
    chain.keeps_moving = true;
    let mock = mock(chain, 1).await;
    let req = fixture_request();
    let claimed = ClaimedInputs::try_from(&req).unwrap();
    let error = check_onchain_state(&mock.provekit, &mock.verifier, &req, claimed)
        .await
        .unwrap_err();
    assert_eq!(error.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(mock.rpc_calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rpc_failures_are_server_errors() {
    let mut chain = Chain::matching_fixture();
    chain.unavailable = true;
    let (status, body) = run(chain, fixture_request()).await.unwrap_err();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body["code"], "internal_server_error");

    let mut chain = Chain::matching_fixture();
    chain.oprf_pk = Err(vec![0xde, 0xad, 0xbe, 0xef]);
    let (status, _) = run(chain, fixture_request()).await.unwrap_err();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

    // A registry key outside the field cannot come from a working registry.
    let mut chain = Chain::matching_fixture();
    chain.cred_pk[0] = U256::MAX;
    let (status, _) = run(chain, fixture_request()).await.unwrap_err();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
}

#[tokio::test]
async fn sheds_load_before_reading_the_chain() {
    let mock = mock(Chain::matching_fixture(), 1).await;
    let _busy = Arc::clone(&mock.provekit.slots)
        .try_acquire_owned()
        .unwrap();
    let error = verify(&mock.provekit, &mock.verifier, fixture_request())
        .await
        .unwrap_err();
    let (status, body) = into_parts(error).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(body["code"], "overloaded");
    assert_eq!(mock.rpc_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rejects_inputs_the_circuit_or_proof_type_does_not_allow() {
    let mut req = fixture_request();
    req.nonce = U256::MAX;
    assert_rejected(
        run(Chain::matching_fixture(), req).await,
        "Public input is outside the circuit field",
    );

    let mut req = fixture_request();
    req.verification = IndexerVerifyInputs::Uniqueness {
        nullifier: U256::from(1),
        action: U256::from(2) << 248,
    };
    assert_rejected(
        run(Chain::matching_fixture(), req).await,
        "Action is not valid for this proof type",
    );

    let mut req = fixture_request();
    req.verification = IndexerVerifyInputs::Session {
        session_id: U256::ZERO,
        session_nullifier: session_nullifier(),
    };
    assert_rejected(
        run(Chain::matching_fixture(), req).await,
        "Session commitment is not valid",
    );

    let mut req = fixture_request();
    req.verification = IndexerVerifyInputs::Session {
        session_id: U256::MAX,
        session_nullifier: session_nullifier(),
    };
    assert_rejected(
        run(Chain::matching_fixture(), req).await,
        "Public input is outside the circuit field",
    );

    let mut req = fixture_request();
    req.credential_genesis_issued_at_min = U256::from(u64::MAX) + U256::from(1);
    assert_rejected(
        run(Chain::matching_fixture(), req).await,
        "Credential genesis issuance lower bound is out of range",
    );
    let mut req = fixture_request();
    req.credential_genesis_issued_at_min = U256::from(u64::MAX);
    assert!(ClaimedInputs::try_from(&req).is_ok());
}

#[test]
fn maps_session_inputs_onto_the_circuit() {
    let mut req = fixture_request();
    let session_nullifier = session_nullifier();
    req.verification = IndexerVerifyInputs::Session {
        session_id: U256::from(42),
        session_nullifier,
    };
    let claimed = ClaimedInputs::try_from(&req).unwrap();
    assert_eq!(claimed.nullifier, session_nullifier.nullifier());
    assert_eq!(claimed.action, session_nullifier.action());
    assert_eq!(claimed.id_commitment, FieldElement::from(42u64));

    let claimed = ClaimedInputs::try_from(&fixture_request()).unwrap();
    assert_eq!(claimed.id_commitment, FieldElement::ZERO);
}

#[test]
fn expiration_matches_the_contract() {
    assert!(check_expiration(100, U256::from(10), 110).is_ok());
    assert!(check_expiration(100, U256::from(10), 111).is_err());
    let status = |result: Result<(), IndexerErrorResponse>| result.unwrap_err().status();
    assert_eq!(
        status(check_expiration(u64::MAX, U256::from(1), 0)),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        status(check_expiration(0, U256::from(u64::MAX) + U256::from(1), 0)),
        StatusCode::INTERNAL_SERVER_ERROR
    );
}

fn router(mock: &Mock, groth16: bool, provekit: bool) -> Router {
    crate::routes::handler(state(mock, provekit), 10, groth16)
}

fn state(mock: &Mock, provekit: bool) -> AppState {
    let tree = mock
        .trees
        .path()
        .join(format!("{}.tmp", uuid::Uuid::new_v4()));
    AppState::new(
        crate::db::DB::unconnected(),
        Arc::new(mock.registry.clone()),
        unsafe { crate::tree::TreeState::new_empty(6, tree) }.unwrap(),
        Arc::new(mock.verifier.clone()),
        None,
        provekit.then(|| mock.provekit.clone()),
    )
}

async fn send(router: Router, path: &str, body: impl Into<Body>) -> axum::response::Response {
    router
        .oneshot(
            http::Request::post(path)
                .header("content-type", "application/json")
                .body(body.into())
                .unwrap(),
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn routes_are_served_only_when_enabled() {
    let mock = mock(Chain::matching_fixture(), 1).await;
    for (groth16, provekit) in [(true, true), (true, false), (false, true), (false, false)] {
        let router = router(&mock, groth16, provekit);
        for (path, enabled) in [("/verify", groth16), ("/verify/provekit", provekit)] {
            let response = send(router.clone(), path, "{}").await;
            // An enabled route rejects the empty body; a disabled one does not exist.
            let expected = if enabled {
                StatusCode::UNPROCESSABLE_ENTITY
            } else {
                StatusCode::NOT_FOUND
            };
            assert_eq!(
                response.status(),
                expected,
                "{path} groth16={groth16} provekit={provekit}"
            );
        }
    }
}

#[tokio::test]
async fn sheds_load_before_reading_the_body() {
    let mock = mock(Chain::matching_fixture(), 1).await;
    let _busy = Arc::clone(&mock.provekit.slots)
        .try_acquire_owned()
        .unwrap();
    // Not JSON, so the route answers 503 only if it never parses the body.
    let response = send(router(&mock, true, true), "/verify/provekit", "not json").await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[http::header::RETRY_AFTER], "1");
    assert_eq!(mock.rpc_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rejects_bodies_over_the_limit() {
    let mock = mock(Chain::matching_fixture(), 1).await;
    let response = send(
        router(&mock, true, true),
        "/verify/provekit",
        vec![b' '; MAX_BODY_BYTES + 1],
    )
    .await;
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn a_cancelled_verification_keeps_its_slot_until_it_ends() {
    let (release, gate) = std::sync::mpsc::channel();
    let (started, running) = tokio::sync::oneshot::channel();
    let artifacts = Arc::new(Stalled {
        started: Mutex::new(Some(started)),
        gate: Mutex::new(gate),
    });
    let slots = Arc::new(Semaphore::new(1));
    let slot = Arc::clone(&slots).try_acquire_owned().unwrap();
    let req = fixture_request();
    let public = NoirNullifierProofPublicInputs {
        issuer_schema_id: req.issuer_schema_id.into(),
        cred_pk: registry_point("issuer public key", Chain::matching_fixture().cred_pk).unwrap(),
        current_timestamp: req.expires_at_min.into(),
        cred_genesis_issued_at_min: FieldElement::ZERO,
        merkle_root: FieldElement::ZERO,
        rp_id: req.rp_id.into(),
        action: FieldElement::ZERO,
        oprf_pk: registry_point("OPRF public key", Chain::matching_fixture().cred_pk).unwrap(),
        signal_hash: FieldElement::ZERO,
        nonce: FieldElement::ZERO,
        id_commitment: FieldElement::ZERO,
    };
    let proof = OprfNullifierProof {
        proof: req.proof,
        nullifier: FieldElement::ZERO,
    };
    let verification = tokio::spawn(verify_proof(artifacts, slot, proof, public));
    running.await.unwrap();
    verification.abort();
    assert!(verification.await.unwrap_err().is_cancelled());
    assert_eq!(
        slots.available_permits(),
        0,
        "the blocking check still holds the slot"
    );

    release.send(()).unwrap();
    let freed = tokio::time::timeout(std::time::Duration::from_secs(5), slots.acquire_owned());
    assert!(freed.await.is_ok(), "the slot is freed once the check ends");
}

#[tokio::test]
async fn counts_each_result() {
    let mut rejected = Chain::matching_fixture();
    rejected.valid_root = false;
    let mut unavailable = Chain::matching_fixture();
    unavailable.unavailable = true;
    let proof_result = if cfg!(debug_assertions) {
        "error"
    } else {
        "valid"
    };
    for (chain, expected) in [
        (Chain::matching_fixture(), proof_result),
        (rejected, "rejected"),
        (unavailable, "error"),
    ] {
        let mock = mock(chain, 1).await;
        let body = serde_json::to_vec(&fixture_request()).unwrap();
        let seen = counted(send(router(&mock, true, true), "/verify/provekit", body)).await;
        assert_eq!(seen, [(expected.to_string(), 1)]);
    }

    // Shed before the body is read, and by `verify` when another request takes the slot first.
    let mock = mock(Chain::matching_fixture(), 1).await;
    let _busy = Arc::clone(&mock.provekit.slots)
        .try_acquire_owned()
        .unwrap();
    let seen = counted(send(router(&mock, true, true), "/verify/provekit", "{}")).await;
    assert_eq!(seen, [("overloaded".to_string(), 1)]);
    let call = handler(State(state(&mock, true)), FreeSlot, Json(fixture_request()));
    let seen = counted(call).await;
    assert_eq!(seen, [("overloaded".to_string(), 1)]);
}

#[tokio::test]
async fn counts_a_dropped_verification_as_abandoned() {
    let (release, gate) = std::sync::mpsc::channel();
    let (started, running) = tokio::sync::oneshot::channel();
    let mut mock = mock(Chain::matching_fixture(), 1).await;
    mock.provekit.artifacts = Arc::new(Stalled {
        started: Mutex::new(Some(started)),
        gate: Mutex::new(gate),
    });
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    {
        let _local = ::metrics::set_default_local_recorder(&recorder);
        let mut call = Box::pin(handler(
            State(state(&mock, true)),
            FreeSlot,
            Json(fixture_request()),
        ));
        tokio::select! {
            _ = &mut call => panic!("the verification must stall"),
            started = running => started.unwrap(),
        }
        drop(call);
    }
    release.send(()).unwrap();
    assert_eq!(results(&snapshotter), [("abandoned".to_string(), 1)]);
}

/// The `/verify/provekit` results counted while `call` runs.
async fn counted<T>(call: impl Future<Output = T>) -> Vec<(String, u64)> {
    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    let _local = ::metrics::set_default_local_recorder(&recorder);
    call.await;
    results(&snapshotter)
}

fn results(snapshotter: &metrics_util::debugging::Snapshotter) -> Vec<(String, u64)> {
    snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, ..)| key.key().name() == METRICS_VERIFY_PROVEKIT_RESULTS)
        .map(|(key, _, _, value)| {
            let result = key
                .key()
                .labels()
                .find(|label| label.key() == "result")
                .unwrap()
                .value()
                .to_string();
            let DebugValue::Counter(count) = value else {
                panic!("{result} is not a counter");
            };
            (result, count)
        })
        .collect()
}

/// Holds the ProveKit check on its blocking thread until the gate opens.
struct Stalled {
    started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    gate: Mutex<std::sync::mpsc::Receiver<()>>,
}

impl ZkArtifactSource for Stalled {
    fn query_material(&self) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        DummyZkArtifactSource.query_material()
    }

    fn nullifier_material(&self) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        DummyZkArtifactSource.nullifier_material()
    }

    fn ownership_prover(&self) -> Result<OwnershipProver, ZkArtifactError> {
        DummyZkArtifactSource.ownership_prover()
    }

    fn ownership_verifier(&self) -> Result<OwnershipVerifier, ZkArtifactError> {
        DummyZkArtifactSource.ownership_verifier()
    }

    fn embedding_similarity_prover(&self) -> Result<EmbeddingSimilarityProver, ZkArtifactError> {
        DummyZkArtifactSource.embedding_similarity_prover()
    }

    fn embedding_similarity_verifier(
        &self,
    ) -> Result<EmbeddingSimilarityVerifier, ZkArtifactError> {
        DummyZkArtifactSource.embedding_similarity_verifier()
    }

    fn oprf_nullifier_verifier(&self) -> Result<OprfNullifierVerifier, ZkArtifactError> {
        if let Some(started) = self.started.lock().unwrap().take() {
            started.send(()).unwrap();
        }
        self.gate.lock().unwrap().recv().unwrap();
        DummyZkArtifactSource.oprf_nullifier_verifier()
    }
}

fn session_nullifier() -> SessionNullifier {
    SessionNullifier::from_ethereum_representation([U256::from(7), U256::from(2) << 248]).unwrap()
}
