#![cfg(feature = "integration-tests")]
#![recursion_limit = "256"]

mod helpers;
use helpers::common::TestSetup;

use std::time::Duration;

use alloy::{
    primitives::Address,
    providers::{DynProvider, Provider as _, ext::AnvilApi as _},
};
use http::StatusCode;
use world_id_indexer::config::{
    BillingConfig, Environment, GlobalConfig, HttpConfig, IndexerConfig, RunMode, TreeCacheConfig,
};
use world_id_primitives::{
    api_types::{
        IndexerBilledRpsResponse, IndexerBillingCapacityResponse, IndexerBillingPeriodsResponse,
    },
    rp::RpId,
};
use world_id_services_common::ProviderArgs;
use world_id_test_utils::anvil::world_id_billing::WorldIDBilling;

fn config(setup: &TestSetup, run_mode: RunMode, billing: Option<BillingConfig>) -> GlobalConfig {
    let cache_path = std::env::temp_dir().join(format!("test_cache_{}.mmap", uuid::Uuid::new_v4()));
    GlobalConfig {
        environment: Environment::Development,
        run_mode,
        db_url: setup.db_url.clone(),
        provider: ProviderArgs::new().with_http_urls([setup.rpc_url()]),
        registry_address: setup.registry_address,
        tree_cache: TreeCacheConfig {
            cache_file_path: cache_path.to_str().unwrap().to_string(),
            tree_depth: 30,
            http_cache_refresh_interval_secs: 30,
        },
        billing,
    }
}

fn billing_config(address: Address, start_block: u64, confirmations: u64) -> BillingConfig {
    BillingConfig {
        address,
        start_block,
        confirmations,
        poll_interval: Duration::from_millis(200),
        max_sync_age_secs: 300,
    }
}

fn http_config(setup: &TestSetup, port: u16) -> HttpConfig {
    HttpConfig {
        verifier_address: setup.verifier_address,
        http_addr: format!("0.0.0.0:{port}").parse().unwrap(),
        db_poll_interval_secs: 1,
        request_timeout_secs: 10,
        sanity_check_interval_secs: None,
    }
}

async fn set_billed(provider: &DynProvider, billing: Address, rp_id: u64, billed: bool) {
    WorldIDBilling::new(billing, provider.clone())
        .setBilledRp(rp_id, billed)
        .send()
        .await
        .expect("setBilledRp should send")
        .with_timeout(Some(Duration::from_secs(10)))
        .get_receipt()
        .await
        .expect("setBilledRp should be mined");
}

/// Polls `GET /billing/billed-rps` until it reports `expected`.
async fn wait_for_billed_rps(url: &str, expected: &[u64]) -> IndexerBilledRpsResponse {
    let expected: Vec<RpId> = expected.iter().copied().map(RpId::new).collect();
    let client = reqwest::Client::new();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    let mut last = None;
    while std::time::Instant::now() < deadline {
        let resp = client
            .get(format!("{url}/billing/billed-rps"))
            .send()
            .await
            .unwrap();
        if resp.status() == StatusCode::OK {
            let body: IndexerBilledRpsResponse = resp.json().await.unwrap();
            if body.billed_rp_ids == expected {
                return body;
            }
            last = Some(body);
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    panic!("billed RPs never became {expected:?}; last response {last:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_billed_rps_follow_the_billing_contract_through_a_reorg() {
    let setup = TestSetup::new().await;
    let deployer = setup._anvil.signer(0).unwrap();
    let billing = setup
        ._anvil
        .deploy_world_id_billing(deployer, setup.verifier_address, setup.registry_address)
        .await
        .expect("failed to deploy WorldIDBilling")
        .billing;
    let provider = setup.provider();

    set_billed(&provider, billing, 7, true).await;
    set_billed(&provider, billing, 8, true).await;
    set_billed(&provider, billing, 8, false).await;

    let global_config = config(
        &setup,
        RunMode::Both {
            indexer_config: IndexerConfig {
                start_block: 0,
                batch_size: 1000,
                tree_max_block_age: 1000,
                blockchain_poll_interval_ms: 200,
                max_concurrent_log_requests: 1,
            },
            http_config: http_config(&setup, 8120),
        },
        Some(billing_config(billing, 0, 0)),
    );
    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });
    TestSetup::wait_for_health("http://127.0.0.1:8120").await;

    let body = wait_for_billed_rps("http://127.0.0.1:8120", &[7]).await;
    assert_eq!(body.chain_id, provider.get_chain_id().await.unwrap());
    assert_eq!(body.billing_contract, billing);
    assert!(body.synced_at > 0);

    // An RP billed on a fork the chain later abandons is dropped again.
    let snapshot: alloy::primitives::U256 = provider
        .raw_request("evm_snapshot".into(), ())
        .await
        .unwrap();
    set_billed(&provider, billing, 9, true).await;
    wait_for_billed_rps("http://127.0.0.1:8120", &[7, 9]).await;

    let reverted: bool = provider
        .raw_request("evm_revert".into(), (snapshot,))
        .await
        .unwrap();
    assert!(reverted);
    // Grow the new fork past the synced block, so its hash is checked against a different block.
    let _: () = provider
        .raw_request("anvil_mine".into(), (5u64,))
        .await
        .unwrap();
    wait_for_billed_rps("http://127.0.0.1:8120", &[7]).await;

    // The reverted fork's nonces are gone; a fresh provider reads the current one.
    let provider = setup.provider();
    set_billed(&provider, billing, 10, true).await;
    wait_for_billed_rps("http://127.0.0.1:8120", &[7, 10]).await;

    indexer_task.abort();
}

/// A reorganization of the start block itself drops the events synced from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_billed_rps_reorg_of_the_start_block() {
    let setup = TestSetup::new().await;
    let deployer = setup._anvil.signer(0).unwrap();
    let billing = setup
        ._anvil
        .deploy_world_id_billing(deployer, setup.verifier_address, setup.registry_address)
        .await
        .expect("failed to deploy WorldIDBilling")
        .billing;
    let provider = setup.provider();

    let snapshot: alloy::primitives::U256 = provider
        .raw_request("evm_snapshot".into(), ())
        .await
        .unwrap();
    // `setBilledRp` is mined in the next block, which the sync starts from.
    let start_block = provider.get_block_number().await.unwrap() + 1;
    set_billed(&provider, billing, 7, true).await;

    let global_config = config(
        &setup,
        RunMode::Both {
            indexer_config: IndexerConfig {
                start_block: 0,
                batch_size: 1000,
                tree_max_block_age: 1000,
                blockchain_poll_interval_ms: 200,
                max_concurrent_log_requests: 1,
            },
            http_config: http_config(&setup, 8122),
        },
        Some(billing_config(billing, start_block, 2)),
    );
    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });
    TestSetup::wait_for_health("http://127.0.0.1:8122").await;
    // The sync stays 2 blocks below the head.
    let _: () = provider
        .raw_request("anvil_mine".into(), (2u64,))
        .await
        .unwrap();
    wait_for_billed_rps("http://127.0.0.1:8122", &[7]).await;

    let reverted: bool = provider
        .raw_request("evm_revert".into(), (snapshot,))
        .await
        .unwrap();
    assert!(reverted);
    let _: () = provider
        .raw_request("anvil_mine".into(), (5u64,))
        .await
        .unwrap();
    wait_for_billed_rps("http://127.0.0.1:8122", &[]).await;

    indexer_task.abort();
}

/// A reorganization to a chain far shorter than the synced block rewinds below the new head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_billed_rps_reorg_to_a_much_shorter_chain() {
    let setup = TestSetup::new().await;
    let deployer = setup._anvil.signer(0).unwrap();
    let billing = setup
        ._anvil
        .deploy_world_id_billing(deployer, setup.verifier_address, setup.registry_address)
        .await
        .expect("failed to deploy WorldIDBilling")
        .billing;
    let provider = setup.provider();
    set_billed(&provider, billing, 7, true).await;

    let global_config = config(
        &setup,
        RunMode::Both {
            indexer_config: IndexerConfig {
                start_block: 0,
                batch_size: 1000,
                tree_max_block_age: 1000,
                blockchain_poll_interval_ms: 200,
                max_concurrent_log_requests: 1,
            },
            http_config: http_config(&setup, 8123),
        },
        Some(billing_config(billing, 0, 0)),
    );
    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });
    TestSetup::wait_for_health("http://127.0.0.1:8123").await;
    wait_for_billed_rps("http://127.0.0.1:8123", &[7]).await;

    // The abandoned fork is more than `REORG_REWIND_BLOCKS` longer than the chain that replaces it.
    let snapshot: alloy::primitives::U256 = provider
        .raw_request("evm_snapshot".into(), ())
        .await
        .unwrap();
    let _: () = provider
        .raw_request("anvil_mine".into(), (300u64,))
        .await
        .unwrap();
    set_billed(&provider, billing, 9, true).await;
    wait_for_billed_rps("http://127.0.0.1:8123", &[7, 9]).await;

    let reverted: bool = provider
        .raw_request("evm_revert".into(), (snapshot,))
        .await
        .unwrap();
    assert!(reverted);
    // A missing checkpoint block is retried, not rewound: the reorganization is detected once the
    // new chain grows past the checkpoint with a different hash.
    let _: () = provider
        .raw_request("anvil_mine".into(), (310u64,))
        .await
        .unwrap();
    wait_for_billed_rps("http://127.0.0.1:8123", &[7]).await;

    indexer_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_billed_rps_unavailable_before_a_current_sync() {
    let setup = TestSetup::new().await;
    let unsynced = Address::repeat_byte(0xb1);

    let global_config = config(
        &setup,
        RunMode::HttpOnly {
            http_config: http_config(&setup, 8121),
        },
        Some(billing_config(unsynced, 0, 0)),
    );
    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });
    TestSetup::wait_for_health("http://127.0.0.1:8121").await;

    let resp = reqwest::get("http://127.0.0.1:8121/billing/billed-rps")
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"].as_str().unwrap(), "billing_not_synced");

    // A sync that has not caught up yet, e.g. mid-backfill or after a rewind, is not served.
    sqlx::query(
        "INSERT INTO billing_sync_checkpoints
             (billing_contract, chain_id, start_block, block_number, block_hash, synced_at)
         VALUES ($1, 31337, 0, 1, $2, NULL)",
    )
    .bind(unsynced.as_slice())
    .bind([0u8; 32].as_slice())
    .execute(&setup.pool)
    .await
    .unwrap();
    let resp = reqwest::get("http://127.0.0.1:8121/billing/billed-rps")
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"].as_str().unwrap(), "billing_not_synced");

    // A synced block long ago is reported as stale rather than served.
    sqlx::query("UPDATE billing_sync_checkpoints SET synced_at = 1 WHERE billing_contract = $1")
        .bind(unsynced.as_slice())
        .execute(&setup.pool)
        .await
        .unwrap();
    let resp = reqwest::get("http://127.0.0.1:8121/billing/billed-rps")
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let json: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(json["code"].as_str().unwrap(), "billing_sync_stale");

    indexer_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn live_billing_reads_distinguish_disabled_and_invalid_contracts() {
    let setup = TestSetup::new().await;
    for (port, billing, expected) in [
        (8125, None, StatusCode::NOT_FOUND),
        (
            8126,
            Some(billing_config(Address::repeat_byte(0xb1), 0, 0)),
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
    ] {
        let global_config = config(
            &setup,
            RunMode::HttpOnly {
                http_config: http_config(&setup, port),
            },
            billing,
        );
        let indexer_task = tokio::spawn(async move {
            unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
        });
        let base = format!("http://127.0.0.1:{port}");
        TestSetup::wait_for_health(&base).await;
        for path in [
            "periods?rp_id=rp_0000000000000007",
            "capacity?rp_id=rp_0000000000000007&period_start=1",
        ] {
            let response = reqwest::get(format!("{base}/billing/{path}"))
                .await
                .unwrap();
            assert_eq!(response.status(), expected, "{path}");
        }
        indexer_task.abort();
    }
}

async fn periods(rp_id: u64) -> IndexerBillingPeriodsResponse {
    reqwest::get(format!(
        "http://127.0.0.1:8124/billing/periods?rp_id={}",
        RpId::new(rp_id)
    ))
    .await
    .unwrap()
    .error_for_status()
    .unwrap()
    .json()
    .await
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn billing_periods_and_capacity_follow_the_rp_schedule() {
    let setup = TestSetup::new().await;
    let deployer = setup._anvil.signer(0).unwrap();
    let anvil = &setup._anvil;
    let keys = anvil
        .deploy_mock_oprf_key_registry(deployer.clone())
        .await
        .unwrap();
    let registry = anvil
        .deploy_rp_registry(deployer.clone(), keys)
        .await
        .unwrap();
    let billing = anvil
        .deploy_world_id_billing(deployer.clone(), setup.verifier_address, registry)
        .await
        .unwrap()
        .billing;
    let provider = setup.provider();
    let chain_id = provider.get_chain_id().await.unwrap();
    // 2030-01-15 01:00 UTC, between the two anniversaries.
    provider
        .anvil_set_next_block_timestamp(1_894_669_200)
        .await
        .unwrap();
    for id in [7, 8] {
        anvil
            .register_rp(
                registry,
                deployer.clone(),
                RpId::new(id),
                deployer.address(),
                deployer.address(),
                format!("rp{id}.test"),
            )
            .await
            .unwrap();
        anvil
            .set_billing_anniversary(deployer.clone(), billing, RpId::new(id), 10, 14 * 60 * 60)
            .await
            .unwrap();
    }
    let period_start = anvil
        .set_billing_anniversary(deployer, billing, RpId::new(7), 20, 3600)
        .await
        .unwrap()
        .start;
    assert_eq!(period_start, 1_894_284_000); // Jan 10, 14:00 UTC
    // Hold the block fixed for the snapshot assertions and mine the exact rollover manually.
    provider.anvil_set_interval_mining(0).await.unwrap();
    // Buying capacity needs an RP with an OPRF key, which this setup does not deploy.
    set_period_capacity(&provider, billing, 7, period_start, 3, 1).await;

    let global_config = config(
        &setup,
        RunMode::HttpOnly {
            http_config: http_config(&setup, 8124),
        },
        Some(billing_config(billing, 0, 0)),
    );
    let indexer_task = tokio::spawn(async move {
        unsafe { world_id_indexer::run_indexer(global_config).await }.unwrap();
    });
    TestSetup::wait_for_health("http://127.0.0.1:8124").await;
    let capacity = |rp_id: u64, period_start: u64| {
        reqwest::get(format!(
            "http://127.0.0.1:8124/billing/capacity?rp_id={}&period_start={period_start}",
            RpId::new(rp_id)
        ))
    };

    assert!(periods(9).await.schedule.is_none());
    let body = periods(7).await;
    assert_eq!(body.chain_id, chain_id);
    assert_eq!(body.billing_contract, billing);
    assert_eq!(body.rp_id, RpId::new(7));
    let head = provider
        .get_block_by_number(body.block_number.into())
        .await
        .unwrap()
        .unwrap()
        .header;
    assert_eq!(body.block_number, head.number);
    assert_eq!(body.block_timestamp, head.timestamp);
    let schedule = body.schedule.unwrap();
    assert_eq!(schedule.current.start, period_start);
    assert_eq!(schedule.current.end, 1_896_962_400); // Feb 10, 14:00 UTC
    assert_eq!(schedule.next.start, schedule.current.end);
    assert_eq!(schedule.next.end, 1_897_779_600); // Feb 20, 01:00 UTC
    let pending = schedule.pending.unwrap();
    assert_eq!((pending.day, pending.seconds_utc), (20, 3600));
    assert_eq!(
        (schedule.active.day, schedule.active.seconds_utc),
        (10, 14 * 60 * 60)
    );
    let resp = capacity(7, period_start).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: IndexerBillingCapacityResponse = resp.json().await.unwrap();
    assert_eq!(body.chain_id, chain_id);
    assert_eq!(body.billing_contract, billing);
    assert_eq!(body.rp_id, RpId::new(7));
    assert_eq!(body.period_start, period_start);
    assert_eq!((body.capacity, body.registered_count), (3, 1));
    assert!(body.has_capacity_left());

    // Capacity belongs to its RP: another RP has none.
    let body: IndexerBillingCapacityResponse = capacity(8, period_start)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!((body.capacity, body.registered_count), (0, 0));
    assert!(!body.has_capacity_left());

    let next = capacity(7, schedule.next.start).await.unwrap();
    assert_eq!(next.status(), StatusCode::OK);
    let next: IndexerBillingCapacityResponse = next.json().await.unwrap();
    assert_eq!((next.capacity, next.registered_count), (0, 0));

    for (rp_id, start) in [(7, 0), (7, period_start + 1), (9, period_start)] {
        let resp = capacity(rp_id, start).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let json: serde_json::Value = resp.json().await.unwrap();
        assert_eq!(json["code"], "invalid_billing_period");
    }

    // Prepay the short period. Its capacity must survive the pending change taking effect.
    set_period_capacity(&provider, billing, 7, schedule.next.start, 5, 0).await;
    let prepaid: IndexerBillingCapacityResponse = capacity(7, schedule.next.start)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(prepaid.capacity, 5);

    // Paid history stays queryable after renewal. An unpaid old start is no longer a valid key.
    provider
        .anvil_set_next_block_timestamp(schedule.current.end)
        .await
        .unwrap();
    provider.anvil_mine(Some(1), None).await.unwrap();
    let renewed = periods(7).await;
    assert_eq!(renewed.block_timestamp, schedule.current.end);
    let renewed = renewed.schedule.unwrap();
    assert_eq!(renewed.current, schedule.next);
    assert_eq!(renewed.active, pending);
    assert!(renewed.pending.is_none());
    assert_eq!(renewed.next.start, renewed.current.end);
    assert_eq!(
        capacity(8, renewed.next.start).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );
    let current: IndexerBillingCapacityResponse = capacity(7, renewed.current.start)
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(current.capacity, prepaid.capacity);
    let paid = capacity(7, period_start).await.unwrap();
    assert_eq!(paid.status(), StatusCode::OK);
    let paid: IndexerBillingCapacityResponse = paid.json().await.unwrap();
    assert_eq!((paid.capacity, paid.registered_count), (3, 1));
    assert_eq!(
        capacity(8, period_start).await.unwrap().status(),
        StatusCode::BAD_REQUEST
    );

    indexer_task.abort();
}

/// Writes `WorldIDBilling._capacities[rp_id][period_start]` (storage slot 6) directly.
async fn set_period_capacity(
    provider: &DynProvider,
    billing: Address,
    rp_id: u64,
    period_start: u64,
    capacity: u64,
    registered_count: u64,
) {
    use alloy::primitives::{B256, U256, keccak256};
    let word = |value: u64| B256::from(U256::from(value));
    let rp_slot = keccak256([word(rp_id), word(6)].concat());
    let slot = U256::from_be_bytes(keccak256([word(period_start), rp_slot].concat()).0);
    for (offset, value) in [(0u64, capacity), (1, registered_count)] {
        let written: bool = provider
            .raw_request(
                "anvil_setStorageAt".into(),
                (billing, B256::from(slot + U256::from(offset)), word(value)),
            )
            .await
            .unwrap();
        assert!(written);
    }
    provider.anvil_mine(Some(1), None).await.unwrap();
}
