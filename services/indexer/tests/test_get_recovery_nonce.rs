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

/// Tests the recovery_nonce endpoint that returns the V3 recovery nonce by account index
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_recovery_nonce_endpoint() {
    let setup = TestSetup::new_v3().await;
    let sk = EdDSAPrivateKey::random(&mut rand::thread_rng());
    let pk = sk.public().to_compressed_bytes().unwrap();
    let pk = U256::from_le_slice(&pk);

    let auth_addr = address!("0x0000000000000000000000000000000000000011");

    // Create an account with a specific authenticator address
    setup.create_account(auth_addr, pk, 1).await;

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
                http_addr: "0.0.0.0:8089".parse().unwrap(),
                db_poll_interval_secs: 1,
                request_timeout_secs: 10,
                sanity_check_interval_secs: None,
                verify: world_id_indexer::config::VerifyConfig::default(),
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

    // Wait for account to be indexed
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

    TestSetup::wait_for_health("http://127.0.0.1:8089").await;

    let client = reqwest::Client::new();

    // Test successful lookup for account index 1
    let resp = client
        .post("http://127.0.0.1:8089/recovery-nonce")
        .json(&serde_json::json!({
            "leaf_index": "0x1"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::OK);
    let json: serde_json::Value = resp.json().await.unwrap();
    let recovery_nonce: U256 = json["recovery_nonce"].as_str().unwrap().parse().unwrap();

    // A new account is at recovery sequence 0, with a deadline at most 30 minutes ahead.
    assert_eq!(recovery_nonce & U256::from(u64::MAX), U256::ZERO);
    let deadline: u64 = (recovery_nonce >> 192_usize).to();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!(
        deadline > now && deadline <= now + 30 * 60 + 60,
        "deadline {deadline}, now {now}"
    );

    // Test zero account index (should fail)
    let resp = client
        .post("http://127.0.0.1:8089/recovery-nonce")
        .json(&serde_json::json!({
            "leaf_index": "0x0"
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"].as_str().unwrap(), "invalid_leaf_index");

    indexer_task.abort();
}
