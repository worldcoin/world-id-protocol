//! Dev client for the World ID OPRF nodes.
//!
//! Sends each kind of OPRF request through an [`Authenticator`], the way a wallet does, to local
//! or deployed nodes. The RPs and the issuer schema must already be registered and have their OPRF
//! keys. Run locally via:
//!
//! ```sh
//! ./local-setup.sh client <command>
//! ```

use std::{
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use alloy::{
    primitives::Address,
    signers::{SignerSync as _, local::PrivateKeySigner},
};
use clap::{Parser, Subcommand};
use eyre::Context as _;
use taceo_oprf::{
    client::{
        Connector, OprfSessions, Uri, finish_sessions, generate_challenge_request, init_sessions,
        to_oprf_uri_many, verify_dlog_equality,
    },
    core::{
        ddlog_equality::shamir::{DLogCommitmentsShamir, DLogProofShareShamir},
        oprf::BlindedOprfRequest,
    },
    types::api::OprfRequest,
};
use uuid::Uuid;
use world_id_core::{
    Authenticator, AuthenticatorError, FieldElement, OprfQueryMode,
    api_types::AccountInclusionProof,
    artifacts::{ZkArtifactSourceExt as _, embedded::EmbeddedZkArtifacts},
    oprf_query_proof::{FullOprfOutput, NullifierQueryAuth, PreparedNullifierQuery},
};
use world_id_primitives::{
    Config, OprfKeyId, OprfPrefix, OprfPrefixedFieldElement as _, ProofRequest, ProofType,
    RequestItem, RequestVersion, ServiceEndpoint, SessionRef, TREE_DEPTH, rp::RpId,
};

/// The seed of the dev client's World ID, registered on first use.
const ACCOUNT_SEED: [u8; 32] = [7; 32];

/// How long the RP signature of a request stays valid.
const REQUEST_VALIDITY: Duration = Duration::from_secs(300);

#[derive(Parser)]
struct Cli {
    /// The URLs of the OPRF nodes
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_NODES",
        value_delimiter = ',',
        default_value = "http://127.0.0.1:10000,http://127.0.0.1:10001,http://127.0.0.1:10002"
    )]
    nodes: Vec<String>,

    /// The number of nodes that need to respond
    #[clap(long, env = "OPRF_DEV_CLIENT_THRESHOLD", default_value = "2")]
    threshold: usize,

    /// The RPC for chain communication
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_CHAIN_RPC_URL",
        default_value = "http://localhost:8545"
    )]
    chain_rpc_url: String,

    /// The URL of the indexer
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_INDEXER_URL",
        default_value = "http://localhost:8080"
    )]
    indexer_url: String,

    /// The URL of the gateway
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_GATEWAY_URL",
        default_value = "http://localhost:8081"
    )]
    gateway_url: String,

    /// Uses chain id 31337 (anvil) instead of 480 (World Chain)
    #[clap(long, env = "OPRF_DEV_CLIENT_ANVIL")]
    anvil: bool,

    /// The address of the `WorldIDRegistry` contract
    #[clap(long, env = "OPRF_DEV_CLIENT_WORLD_ID_REGISTRY_CONTRACT")]
    world_id_registry_contract: Address,

    /// The id of an RP whose signer is `rp_signer`
    #[clap(long, env = "OPRF_DEV_CLIENT_RP_ID")]
    rp_id: u64,

    /// The id of an RP whose signer is a WIP-101 contract accepting `rp_signer`'s signatures
    #[clap(long, env = "OPRF_DEV_CLIENT_WIP101_RP_ID")]
    wip101_rp_id: Option<u64>,

    /// The private key that signs the RPs' requests
    ///
    /// Default is anvil wallet 0
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_RP_SIGNER_PRIVATE_KEY",
        default_value = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
        hide_default_value = true
    )]
    rp_signer: PrivateKeySigner,

    /// The id of an issuer schema
    #[clap(long, env = "OPRF_DEV_CLIENT_ISSUER_SCHEMA_ID")]
    issuer_schema_id: u64,

    /// The OPRF routes to query
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_OPRF_QUERY_MODE",
        value_enum,
        default_value_t = OprfQueryModeArg::V1
    )]
    oprf_query_mode: OprfQueryModeArg,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Sends each kind of OPRF request once
    Smoke,
    /// Measures how fast the nodes answer the init and the finish requests of uniqueness
    /// nullifier queries
    ///
    /// Proves all queries before sending any, then sends all init requests before any finish
    /// request, so each phase is timed on its own. The nodes reject queries whose `created_at` is
    /// older than their `created_at_max_difference` (5 minutes by default) once they are sent,
    /// which limits the number of runs.
    Stress {
        /// The number of queries
        #[clap(long, env = "OPRF_DEV_CLIENT_RUNS", default_value = "10")]
        runs: NonZeroU32,

        /// Sends the requests of a phase one after the other instead of all at once
        #[clap(long, env = "OPRF_DEV_CLIENT_SEQUENTIAL")]
        sequential: bool,
    },
}

#[derive(clap::ValueEnum, Clone, Copy)]
enum OprfQueryModeArg {
    /// The Groth16 query proof, to the V1 routes
    V1,
    /// The Groth16 and the ProveKit query proof, to the V2 routes
    V2,
}

impl From<OprfQueryModeArg> for OprfQueryMode {
    fn from(mode: OprfQueryModeArg) -> Self {
        match mode {
            OprfQueryModeArg::V1 => Self::V1,
            OprfQueryModeArg::V2 => Self::V2,
        }
    }
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let _guard = telemetry_batteries::init();
    rustls::crypto::ring::default_provider()
        .install_default()
        .expect("can install the TLS crypto provider");
    let cli = Cli::parse();
    let client = DevClient::init(&cli)
        .await
        .context("while creating the dev client")?;

    match cli.command {
        Command::Smoke => client.smoke().await,
        Command::Stress { runs, sequential } => stress(&client, runs, sequential).await,
    }
}

/// Proves `runs` uniqueness nullifier queries, then sends their init requests and after those
/// their finish requests, each phase all at once unless `sequential`, and verifies the answers.
async fn stress(client: &DevClient, runs: NonZeroU32, sequential: bool) -> eyre::Result<()> {
    // A regular query first checks that the nodes answer, and gets the OPRF public key that
    // verifies the stress test's answers.
    let oprf_public_key = client
        .uniqueness_nullifier(client.rp_id)
        .await
        .context("while requesting a uniqueness nullifier")?
        .verifiable_oprf_output
        .oprf_public_key;

    tracing::info!(runs, "proving queries..");
    let start = Instant::now();
    let mut init_requests = Vec::new();
    for _ in 0..runs.get() {
        let query = client.prepare_uniqueness_query(client.rp_id).await?;
        let services = to_oprf_uri_many(&client.nodes, query.module())?;
        let (blinded_query, auth) = query.into_request_parts();
        let request = OprfRequest {
            request_id: Uuid::new_v4(),
            blinded_query: blinded_query.blinded_query(),
            auth,
        };
        init_requests.push(InitRequest { services, request });
    }
    tracing::info!(elapsed = ?start.elapsed(), "proved queries");

    let initialized = send_init_requests(client, init_requests, sequential).await?;
    let finished = send_finish_requests(initialized, sequential).await?;

    for query in finished {
        verify_dlog_equality(
            query.request_id,
            oprf_public_key,
            &query.blinded_query,
            &query.proof_shares,
            query.challenge,
        )
        .with_context(|| format!("while verifying the answers to {}", query.request_id))?;
    }
    tracing::info!("stress test successful");
    Ok(())
}

/// The init request of a query, and the nodes' URIs for its route.
struct InitRequest {
    services: Vec<Uri>,
    request: OprfRequest<NullifierQueryAuth>,
}

/// A query whose sessions the nodes initialized.
struct InitializedQuery {
    request_id: Uuid,
    blinded_query: BlindedOprfRequest,
    sessions: OprfSessions,
}

/// A query the nodes answered.
struct FinishedQuery {
    request_id: Uuid,
    blinded_query: BlindedOprfRequest,
    challenge: DLogCommitmentsShamir,
    proof_shares: Vec<DLogProofShareShamir>,
}

/// Sends the init requests, all at once unless `sequential`, and logs how fast the nodes answered.
async fn send_init_requests(
    client: &DevClient,
    requests: Vec<InitRequest>,
    sequential: bool,
) -> eyre::Result<Vec<InitializedQuery>> {
    let init = |InitRequest { services, request }| {
        let threshold = client.threshold;
        let connector = client.connector.clone();
        async move {
            let start = Instant::now();
            let request_id = request.request_id;
            let blinded_query = BlindedOprfRequest::new(request.blinded_query);
            let sessions = init_sessions(request_id, &services, threshold, request, connector)
                .await
                .map_err(|errors| {
                    eyre::eyre!("could not initialize the sessions of {request_id}: {errors:?}")
                })?;
            let query = InitializedQuery {
                request_id,
                blinded_query,
                sessions,
            };
            eyre::Ok((query, start.elapsed()))
        }
    };

    tracing::info!("sending init requests..");
    let start = Instant::now();
    let mut answers = Vec::with_capacity(requests.len());
    if sequential {
        for request in requests {
            answers.push(init(request).await?);
        }
    } else {
        let tasks = requests
            .into_iter()
            .map(|request| tokio::spawn(init(request)))
            .collect::<Vec<_>>();
        for task in tasks {
            answers.push(task.await??);
        }
    }
    let total = start.elapsed();

    let (queries, latencies) = answers.into_iter().unzip();
    log_latencies("init", total, latencies)?;
    Ok(queries)
}

/// Sends the finish requests, all at once unless `sequential`, and logs how fast the nodes
/// answered.
async fn send_finish_requests(
    queries: Vec<InitializedQuery>,
    sequential: bool,
) -> eyre::Result<Vec<FinishedQuery>> {
    let requests = queries
        .into_iter()
        .map(|query| {
            let challenge = generate_challenge_request(&query.sessions);
            (query, challenge)
        })
        .collect::<Vec<_>>();
    let finish = |(query, challenge): (InitializedQuery, DLogCommitmentsShamir)| async move {
        let start = Instant::now();
        let proof_shares = finish_sessions(query.sessions, challenge.clone())
            .await
            .with_context(|| format!("while finishing the sessions of {}", query.request_id))?;
        let query = FinishedQuery {
            request_id: query.request_id,
            blinded_query: query.blinded_query,
            challenge,
            proof_shares,
        };
        eyre::Ok((query, start.elapsed()))
    };

    tracing::info!("sending finish requests..");
    let start = Instant::now();
    let mut answers = Vec::with_capacity(requests.len());
    if sequential {
        for request in requests {
            answers.push(finish(request).await?);
        }
    } else {
        let tasks = requests
            .into_iter()
            .map(|request| tokio::spawn(finish(request)))
            .collect::<Vec<_>>();
        for task in tasks {
            answers.push(task.await??);
        }
    }
    let total = start.elapsed();

    let (queries, latencies) = answers.into_iter().unzip();
    log_latencies("finish", total, latencies)?;
    Ok(queries)
}

/// Logs the throughput and the latencies of the requests of `phase`, which took `total`.
fn log_latencies(phase: &str, total: Duration, mut latencies: Vec<Duration>) -> eyre::Result<()> {
    latencies.sort_unstable();
    let requests = u32::try_from(latencies.len())?;
    let throughput = f64::from(requests) / total.as_secs_f64();
    tracing::info!(
        phase,
        requests,
        ?total,
        throughput = format!("{throughput:.1} req/s"),
        average = ?latencies.iter().sum::<Duration>() / requests,
        p50 = ?percentile(&latencies, 50),
        p99 = ?percentile(&latencies, 99),
        max = ?latencies.last(),
        "nodes answered"
    );
    Ok(())
}

/// The nearest-rank `p`th percentile of the non-empty, ascending `sorted`.
fn percentile(sorted: &[Duration], p: usize) -> Duration {
    sorted[(sorted.len() * p).div_ceil(100).saturating_sub(1)]
}

/// A World ID and the RPs and issuer schema it sends OPRF requests for.
struct DevClient {
    authenticator: Authenticator,
    inclusion_proof: AccountInclusionProof<TREE_DEPTH>,
    /// The nodes and connector for the stress test, which runs the OPRF protocol's steps itself.
    nodes: Vec<String>,
    threshold: usize,
    connector: Connector,
    rp_signer: PrivateKeySigner,
    rp_id: RpId,
    wip101_rp_id: Option<RpId>,
    issuer_schema_id: u64,
}

impl DevClient {
    async fn init(cli: &Cli) -> eyre::Result<Self> {
        let config = Config::new(
            Some(cli.chain_rpc_url.clone()),
            if cli.anvil { 31_337 } else { 480 },
            cli.world_id_registry_contract,
            ServiceEndpoint::direct(cli.indexer_url.clone()),
            ServiceEndpoint::direct(cli.gateway_url.clone()),
            cli.nodes.clone(),
            cli.threshold,
        )
        .context("while creating the World ID config")?;

        tracing::info!("creating account..");
        let artifacts = Arc::new(EmbeddedZkArtifacts.cached());
        let authenticator = Authenticator::init_or_register(&ACCOUNT_SEED, config, None, artifacts)
            .await
            .context("while creating the account")?
            .with_oprf_query_mode(OprfQueryMode::from(cli.oprf_query_mode));
        let inclusion_proof = fetch_inclusion_proof(&authenticator)
            .await
            .context("while fetching the inclusion proof")?;

        Ok(Self {
            authenticator,
            inclusion_proof,
            nodes: cli.nodes.clone(),
            threshold: cli.threshold,
            connector: ws_connector(),
            rp_signer: cli.rp_signer.clone(),
            rp_id: RpId::new(cli.rp_id),
            wip101_rp_id: cli.wip101_rp_id.map(RpId::new),
            issuer_schema_id: cli.issuer_schema_id,
        })
    }

    /// Sends each kind of OPRF request once.
    async fn smoke(&self) -> eyre::Result<()> {
        let nullifier = self
            .uniqueness_nullifier(self.rp_id)
            .await
            .context("while requesting a uniqueness nullifier")?
            .oprf_output();
        tracing::info!(%nullifier, "received uniqueness nullifier");

        if let Some(rp_id) = self.wip101_rp_id {
            let nullifier = self
                .uniqueness_nullifier(rp_id)
                .await
                .context("while requesting a uniqueness nullifier of the WIP-101 RP")?
                .oprf_output();
            tracing::info!(%nullifier, "received uniqueness nullifier of the WIP-101 RP");
        }

        let nullifier = self.session_nullifier().await?;
        tracing::info!(%nullifier, "received session nullifier");

        let blinding_factor = self
            .authenticator
            .generate_credential_blinding_factor(self.issuer_schema_id)
            .await
            .context("while requesting a credential blinding factor")?;
        tracing::info!(%blinding_factor, "received credential blinding factor");
        Ok(())
    }

    async fn uniqueness_nullifier(&self, rp_id: RpId) -> eyre::Result<FullOprfOutput> {
        let action =
            FieldElement::random_with_prefix(&mut rand::thread_rng(), OprfPrefix::Uniqueness);
        let request =
            self.proof_request(rp_id, ProofType::Uniqueness { action }, SessionRef::None)?;
        let output = self
            .authenticator
            .generate_nullifier(&request, now(), Some(self.inclusion_proof.clone()))
            .await?;
        Ok(output)
    }

    /// Proves the query of a uniqueness nullifier without sending it.
    async fn prepare_uniqueness_query(&self, rp_id: RpId) -> eyre::Result<PreparedNullifierQuery> {
        let action =
            FieldElement::random_with_prefix(&mut rand::thread_rng(), OprfPrefix::Uniqueness);
        let request =
            self.proof_request(rp_id, ProofType::Uniqueness { action }, SessionRef::None)?;
        let query = self
            .authenticator
            .prepare_nullifier_query(&request, now(), Some(self.inclusion_proof.clone()))
            .await
            .context("while proving a uniqueness nullifier query")?;
        Ok(query)
    }

    /// Creates a session and requests a nullifier in it.
    async fn session_nullifier(&self) -> eyre::Result<FieldElement> {
        let request = self.proof_request(self.rp_id, ProofType::Session, SessionRef::Create)?;
        let (session_id, _) = self
            .authenticator
            .build_session_id(&request, None, Some(self.inclusion_proof.clone()))
            .await
            .context("while creating a session")?;

        let request = self.proof_request(
            self.rp_id,
            ProofType::Session,
            SessionRef::Existing(session_id),
        )?;
        let output = self
            .authenticator
            .generate_nullifier(&request, now(), Some(self.inclusion_proof.clone()))
            .await
            .context("while requesting a session nullifier")?;
        Ok(output.oprf_output())
    }

    fn proof_request(
        &self,
        rp_id: RpId,
        proof_type: ProofType,
        session_id: SessionRef,
    ) -> eyre::Result<ProofRequest> {
        let nonce = FieldElement::random(&mut rand::thread_rng());
        let created_at = now();
        let expires_at = created_at + REQUEST_VALIDITY.as_secs();
        let msg = world_id_primitives::rp::compute_rp_signature_msg(
            *nonce,
            created_at,
            expires_at,
            proof_type.action().map(|action| *action),
        );
        let signature = self.rp_signer.sign_message_sync(&msg)?;

        Ok(ProofRequest {
            id: "dev-client".to_owned(),
            version: RequestVersion::V1,
            proof_type,
            created_at,
            expires_at,
            rp_id,
            oprf_key_id: OprfKeyId::from(rp_id.into_inner()),
            session_id,
            signature,
            nonce,
            requests: vec![RequestItem {
                identifier: "dev-client".to_owned(),
                issuer_schema_id: self.issuer_schema_id,
                signal: None,
                genesis_issued_at_min: None,
                expires_at_min: None,
            }],
            constraints: None,
        })
    }
}

/// Fetches the account's inclusion proof once the indexer has indexed it.
async fn fetch_inclusion_proof(
    authenticator: &Authenticator,
) -> eyre::Result<AccountInclusionProof<TREE_DEPTH>> {
    // The indexer polls the chain, so it answers 404 (not indexed yet) or 423 (insertion
    // pending) for a freshly created account until its next poll.
    let indexer_not_ready = |e: &AuthenticatorError| {
        matches!(
            e,
            AuthenticatorError::IndexerError { status, .. }
                if status.as_u16() == 404 || status.as_u16() == 423
        )
    };
    let backoff = backon::ExponentialBuilder::default()
        .with_min_delay(Duration::from_millis(500))
        .with_factor(1.5)
        .without_max_times()
        .with_total_delay(Some(Duration::from_secs(30)));
    let inclusion_proof =
        backon::Retryable::retry(|| authenticator.fetch_inclusion_proof(), backoff)
            .when(indexer_not_ready)
            .await?;
    Ok(inclusion_proof)
}

/// The connector for the WebSocket connections to the nodes: TLS with the web PKI roots.
fn ws_connector() -> Connector {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Connector::Rustls(Arc::new(config))
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_secs()
}
