#![cfg(feature = "integration-tests")]
#![recursion_limit = "256"]

mod helpers;
use helpers::common::{TestSetup, query_count};

use std::time::Duration;

use alloy::primitives::{U256, address};
use eddsa_babyjubjub::EdDSAPrivateKey;
use http::StatusCode;
use world_id_indexer::config::{
    Environment, GlobalConfig, HttpConfig, IndexerConfig, RunMode, TreeCacheConfig,
};
use world_id_services_common::ProviderArgs;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_get_authenticators_returns_slots_from_one_account_state() {
    let setup = TestSetup::new().await;
    let sk = EdDSAPrivateKey::random(&mut rand::thread_rng());
    let pk = sk.public().to_compressed_bytes().unwrap();
    let pk = U256::from_le_slice(&pk);

    let auth_addr = address!("0x0000000000000000000000000000000000000011");
    let commitment: u64 = 42;

    let agent = alloy::signers::local::PrivateKeySigner::random();
    setup
        .create_account_with_recovery_agent(auth_addr, pk, commitment, agent.address())
        .await;

    let temp_cache_path =
        std::env::temp_dir().join(format!("test_cache_{}.mmap", uuid::Uuid::new_v4()));
    let global_config = GlobalConfig {
        environment: Environment::Development,
        run_mode: RunMode::Both {
            indexer_config: IndexerConfig {
                start_block: 0,
                batch_size: 1000,
                tree_max_block_age: 1000,
                blockchain_poll_interval_ms: 1000,
                max_concurrent_log_requests: 1,
            },
            http_config: HttpConfig {
                verifier_address: setup.verifier_address,
                http_addr: "0.0.0.0:8110".parse().unwrap(),
                db_poll_interval_secs: 1,
                request_timeout_secs: 10,
                sanity_check_interval_secs: None,
            },
        },
        db_url: setup.db_url.clone(),
        provider: ProviderArgs::new().with_http_urls([setup.rpc_url()]),
        registry_address: setup.registry_address,
        tree_cache: TreeCacheConfig {
            cache_file_path: temp_cache_path.to_str().unwrap().to_string(),
            tree_depth: 30,
            http_cache_refresh_interval_secs: 30,
        },
        billing: None,
    };

    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });

    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    loop {
        let c = query_count(&setup.pool).await;
        if c >= 1 {
            break;
        }
        if std::time::Instant::now() > deadline {
            panic!("timeout waiting for backfill; count {c}");
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    TestSetup::wait_for_health("http://127.0.0.1:8110").await;

    let client = reqwest::Client::new();

    let resp = client
        .post("http://127.0.0.1:8110/authenticators")
        .json(&serde_json::json!({ "leaf_index": "0x1" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();

    assert_eq!(json["offchain_signer_commitment"], "0x2a");
    assert_eq!(json["recovery_counter"], "0x0");
    assert_eq!(
        json["authenticator_pubkeys"],
        serde_json::json!([format!("{pk:#x}")])
    );
    assert_eq!(
        json["authenticator_addresses"],
        serde_json::json!([auth_addr.to_checksum(None)])
    );

    let enrollment = client
        .post("http://127.0.0.1:8110/enrollment")
        .json(&serde_json::json!({ "leaf_index": "0x1" }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<serde_json::Value>()
        .await
        .unwrap();
    assert_eq!(enrollment["current"], json);
    assert_eq!(
        enrollment["original"]["recovery_address"],
        serde_json::json!(agent.address())
    );
    for field in [
        "authenticator_addresses",
        "authenticator_pubkeys",
        "offchain_signer_commitment",
    ] {
        assert_eq!(enrollment["original"][field], json[field]);
    }
    for (leaf, status) in [
        ("0x0", StatusCode::BAD_REQUEST),
        ("0x2", StatusCode::NOT_FOUND),
    ] {
        let response = client
            .post("http://127.0.0.1:8110/enrollment")
            .json(&serde_json::json!({ "leaf_index": leaf }))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
    }

    let resp = client
        .post("http://127.0.0.1:8110/authenticators")
        .json(&serde_json::json!({ "leaf_index": "0x2" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_FOUND);

    let resp = client
        .post("http://127.0.0.1:8110/authenticators")
        .json(&serde_json::json!({ "leaf_index": "0x0" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"], "invalid_leaf_index");

    assert!(enrollment["latest_recovery"].is_null());
    let replacement = address!("0x0000000000000000000000000000000000000022");
    setup
        .recover_account(
            1,
            replacement,
            pk,
            U256::from(commitment),
            U256::from(43),
            &agent,
        )
        .await;
    let recovered = tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let response = client
                .post("http://127.0.0.1:8110/enrollment")
                .json(&serde_json::json!({"leaf_index":"0x1"}))
                .send()
                .await
                .unwrap();
            if response.status() == StatusCode::OK {
                break response.json::<serde_json::Value>().await.unwrap();
            }
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(recovered["original"], enrollment["original"]);
    assert_eq!(
        recovered["latest_recovery"]["recovery_address"],
        serde_json::json!(agent.address())
    );
    for field in [
        "authenticator_addresses",
        "authenticator_pubkeys",
        "offchain_signer_commitment",
    ] {
        assert_eq!(
            recovered["latest_recovery"][field],
            recovered["current"][field]
        );
    }

    indexer_task.abort();
}
