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
use tokio::task::JoinSet;
use world_id_core::{
    Authenticator, AuthenticatorError, FieldElement, OprfQueryMode,
    api_types::AccountInclusionProof,
    artifacts::{ZkArtifactSourceExt as _, embedded::EmbeddedZkArtifacts},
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
    /// Repeats the smoke requests
    Stress {
        /// How often to repeat the smoke requests
        #[clap(long, env = "OPRF_DEV_CLIENT_RUNS", default_value = "10")]
        runs: NonZeroU32,

        /// Repeats them one after the other instead of concurrently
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
        Command::Stress { runs, sequential } => stress(Arc::new(client), runs, sequential).await,
    }
}

/// Repeats the smoke requests `runs` times, concurrently unless `sequential`.
async fn stress(client: Arc<DevClient>, runs: NonZeroU32, sequential: bool) -> eyre::Result<()> {
    let timed_smoke = |client: Arc<DevClient>| async move {
        let start = Instant::now();
        client.smoke().await?;
        eyre::Ok(start.elapsed())
    };

    let start = Instant::now();
    let mut durations = Vec::new();
    if sequential {
        for _ in 0..runs.get() {
            durations.push(timed_smoke(Arc::clone(&client)).await?);
        }
    } else {
        let mut tasks = (0..runs.get())
            .map(|_| timed_smoke(Arc::clone(&client)))
            .collect::<JoinSet<_>>();
        while let Some(duration) = tasks.join_next().await {
            durations.push(duration??);
        }
    }
    let average = durations.iter().sum::<Duration>() / runs.get();
    tracing::info!(runs, total = ?start.elapsed(), ?average, "stress test successful");
    Ok(())
}

/// A World ID and the RPs and issuer schema it sends OPRF requests for.
struct DevClient {
    authenticator: Authenticator,
    inclusion_proof: AccountInclusionProof<TREE_DEPTH>,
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
            .context("while requesting a uniqueness nullifier")?;
        tracing::info!(%nullifier, "received uniqueness nullifier");

        if let Some(rp_id) = self.wip101_rp_id {
            let nullifier = self
                .uniqueness_nullifier(rp_id)
                .await
                .context("while requesting a uniqueness nullifier of the WIP-101 RP")?;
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

    async fn uniqueness_nullifier(&self, rp_id: RpId) -> eyre::Result<FieldElement> {
        let action =
            FieldElement::random_with_prefix(&mut rand::thread_rng(), OprfPrefix::Uniqueness);
        let request =
            self.proof_request(rp_id, ProofType::Uniqueness { action }, SessionRef::None)?;
        let output = self
            .authenticator
            .generate_nullifier(&request, now(), Some(self.inclusion_proof.clone()))
            .await?;
        Ok(output.oprf_output())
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

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time is after the epoch")
        .as_secs()
}
