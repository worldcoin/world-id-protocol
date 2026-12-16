use std::{
    str::FromStr as _,
    sync::Arc,
    time::{Duration, Instant},
};

use alloy::{
    network::EthereumWallet,
    primitives::Address,
    providers::{Provider as _, ProviderBuilder},
    signers::{
        k256::ecdsa::SigningKey,
        local::{LocalSigner, PrivateKeySigner},
    },
};
use ark_bn254::Bn254;
use ark_groth16::Proof;
use clap::Parser;
use eyre::Context as _;
use rand::{CryptoRng, Rng, SeedableRng as _};
use secrecy::ExposeSecret as _;
use serde::Serialize;
use taceo_oprf::{
    client::{VerifiableOprfOutput, delegate_distributed_oprf},
    core::oprf::BlindingFactor,
    dev_client::{Command, DevClient, DevClientConfig, health_checks},
};
use tokio::task::JoinSet;
use world_id_core::{
    Authenticator, AuthenticatorError, EdDSAPrivateKey, EdDSASignature, FieldElement,
    OprfQueryMode,
    artifacts::{ZkArtifactSource, ZkArtifactSourceExt as _, cached::CachedZkArtifactSource},
    oprf_query_proof::check_query_input_validity,
};
use world_id_primitives::{
    AuthenticatorPublicKeySet, TREE_DEPTH,
    merkle::MerkleInclusionProof,
    oprf::{
        CredentialBlindingFactorOprfRequestAuthGroth16,
        CredentialBlindingFactorOprfRequestAuthProveKit, NullifierOprfRequestAuthGroth16,
        NullifierOprfRequestAuthProveKit, SessionOprfRequestAuthProveKit,
    },
    poseidon::ds,
};
use world_id_proof::{
    WhirR1CSProof,
    circuit_inputs::QueryProofCircuitInput,
    noir_oprf_query_proof::{generate_oprf_query_proof_with_prover, verify_oprf_query_proof},
};

const HARDCODED_RP_SIGNER: &str =
    "1111111111111111111111111111111111111111111111111111111111111111";

pub struct CreateQueryProofArgs<'a> {
    pub authenticator_signature: EdDSASignature,
    pub action: FieldElement,
    pub nonce: FieldElement,
    pub rp_id: u64,
    pub blinding_factor: BlindingFactor,
    pub inclusion_proof: MerkleInclusionProof<TREE_DEPTH>,
    pub key_set: AuthenticatorPublicKeySet,
    pub key_index: u64,
    pub artifacts: &'a dyn ZkArtifactSource,
    pub mode: OprfQueryMode,
}

/// The Groth16 query proof, plus the ProveKit one in [`OprfQueryMode::ProveKit`].
pub struct QueryProofs {
    pub groth16_proof: Proof<Bn254>,
    pub provekit_proof: Option<WhirR1CSProof>,
}

/// A nullifier or session request auth, Groth16 or ProveKit; serializes as the inner auth.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum NullifierAuth {
    Groth16(NullifierOprfRequestAuthGroth16),
    ProveKit(NullifierOprfRequestAuthProveKit),
    SessionProveKit(SessionOprfRequestAuthProveKit),
}

/// A credential blinding factor request auth, Groth16 or ProveKit; serializes as the inner auth.
#[derive(Clone, Serialize)]
#[serde(untagged)]
pub enum CredentialBlindingFactorAuth {
    Groth16(CredentialBlindingFactorOprfRequestAuthGroth16),
    ProveKit(CredentialBlindingFactorOprfRequestAuthProveKit),
}

/// Proves and verifies `args.mode`'s query proofs and checks each outputs the expected `q`.
pub fn create_query_proofs(args: CreateQueryProofArgs<'_>) -> eyre::Result<QueryProofs> {
    let CreateQueryProofArgs {
        authenticator_signature,
        action,
        nonce,
        rp_id: id,
        blinding_factor,
        inclusion_proof,
        key_set,
        key_index,
        artifacts,
        mode,
    } = args;
    let siblings: [ark_babyjubjub::Fq; TREE_DEPTH] = inclusion_proof.siblings.map(|s| *s);

    let query_proof_input = QueryProofCircuitInput::<TREE_DEPTH> {
        pk: key_set.as_affine_array(),
        pk_index: key_index.into(),
        s: authenticator_signature.s,
        r: authenticator_signature.r,
        merkle_root: *inclusion_proof.root,
        depth: ark_babyjubjub::Fq::from(TREE_DEPTH as u64),
        mt_index: inclusion_proof.leaf_index.into(),
        siblings,
        beta: blinding_factor.beta(),
        rp_id: ark_babyjubjub::Fq::from(id),
        action: *action,
        nonce: *nonce,
    };

    let blinded_query = check_query_input_validity(&query_proof_input)?;

    let provekit_proof = match mode {
        OprfQueryMode::Groth16 => None,
        OprfQueryMode::ProveKit => {
            let proof = generate_oprf_query_proof_with_prover(
                query_proof_input.clone(),
                artifacts.oprf_query_prover()?,
            )?;
            eyre::ensure!(
                proof.q == blinded_query,
                "the ProveKit query proof's q differs from the blinded query"
            );
            verify_oprf_query_proof(
                &proof,
                inclusion_proof.root,
                FieldElement::from(id),
                action,
                nonce,
                artifacts,
            )
            .context("while verifying the ProveKit query proof")?;
            Some(proof.proof)
        }
    };

    let query_material = artifacts.query_material()?;
    let (groth16_proof, public_inputs) =
        query_material.generate_proof(&query_proof_input, &mut rand::thread_rng())?;
    query_material
        .verify_proof(&groth16_proof, &public_inputs)
        .context("while verifying the Groth16 query proof")?;
    eyre::ensure!(
        public_inputs.get(..2) == Some(&[blinded_query.x, blinded_query.y][..]),
        "the Groth16 query proof's q differs from the blinded query"
    );

    Ok(QueryProofs {
        groth16_proof,
        provekit_proof,
    })
}

/// The `--oprf-query-mode` values.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default)]
pub enum OprfQueryModeArg {
    /// The Groth16 query proof, to the Groth16 routes.
    #[default]
    Groth16,
    /// The Groth16 and the ProveKit query proof, to the ProveKit routes.
    #[value(name = "provekit")]
    ProveKit,
}

impl From<OprfQueryModeArg> for OprfQueryMode {
    fn from(mode: OprfQueryModeArg) -> Self {
        match mode {
            OprfQueryModeArg::Groth16 => Self::Groth16,
            OprfQueryModeArg::ProveKit => Self::ProveKit,
        }
    }
}

/// Shared configuration structure for both client types
#[derive(Parser, Debug)]
pub struct WorldDevClientConfig {
    /// Indexer address
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_INDEXER_URL",
        default_value = "http://localhost:8080"
    )]
    pub indexer_url: String,

    /// Gateway address
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_GATEWAY_URL",
        default_value = "http://localhost:8081"
    )]
    pub gateway_url: String,

    /// If set to `true` uses chain_id 31_337 (anvil). If set to `false` uses chain_id 480 (world chain).
    #[clap(long, env = "OPRF_DEV_CLIENT_ANVIL")]
    pub anvil: bool,

    /// The Address of the WorldIDRegistry contract.
    #[clap(long, env = "OPRF_DEV_CLIENT_WORLD_ID_REGISTRY_CONTRACT")]
    pub world_id_registry_contract: Address,

    /// The Address of the WorldIDRegistry contract.
    #[clap(long, env = "OPRF_DEV_CLIENT_USE_HARDCODED_RP_SIGNER")]
    pub use_hardcoded_rp_signer: bool,

    /// OPRF routes to query: `groth16` (Groth16) or `provekit` (Groth16 + ProveKit, release-built
    /// nodes).
    #[clap(
        long,
        env = "OPRF_DEV_CLIENT_OPRF_QUERY_MODE",
        value_enum,
        default_value_t = OprfQueryModeArg::Groth16
    )]
    pub oprf_query_mode: OprfQueryModeArg,

    /// Makes `stress-test-oprf` send each query once, to the delegate endpoint of this OPRF node,
    /// which runs the OPRF protocol with every node. Only the `ProveKit` routes have a delegate
    /// endpoint, so the queries carry `ProveKit` query proofs whatever `--oprf-query-mode` says.
    // TODO: move to the `stress-test-oprf` command of taceo-oprf-dev-client, which cannot be
    // extended from here.
    #[clap(long, env = "OPRF_DEV_CLIENT_STRESS_TEST_DELEGATE")]
    pub stress_test_delegate: Option<String>,

    #[clap(flatten)]
    pub config: DevClientConfig,
}

/// Shared client components
pub struct SharedDevClientComponents {
    pub authenticator: Authenticator,
    pub signer: LocalSigner<SigningKey>,
    pub authenticator_private_key: EdDSAPrivateKey,
    /// One cached artifact source for every proof, so provers are decompressed once.
    pub artifacts: Arc<CachedZkArtifactSource>,
    pub oprf_query_mode: OprfQueryMode,
}

impl SharedDevClientComponents {
    pub async fn fetch_inclusion_proof(
        &self,
    ) -> eyre::Result<(
        MerkleInclusionProof<TREE_DEPTH>,
        AuthenticatorPublicKeySet,
        u64,
    )> {
        // Under poll-based indexer sync the indexer is eventually-consistent: a freshly
        // created account may not be indexed until the next poll tick. Retry the read while
        // the indexer reports "not indexed yet" (404) or "insertion pending" (423 Locked),
        // and bail immediately on any other error.
        let indexer_not_ready = |e: &AuthenticatorError| {
            matches!(
                e,
                AuthenticatorError::IndexerError { status, .. }
                    if status.as_u16() == 404 || status.as_u16() == 423
            )
        };
        let backoff = backon::ExponentialBuilder::default()
            .with_min_delay(std::time::Duration::from_millis(500))
            .with_factor(1.5)
            .without_max_times()
            .with_total_delay(Some(std::time::Duration::from_secs(30)));
        let account_inclusion_proof =
            backon::Retryable::retry(|| self.authenticator.fetch_inclusion_proof(), backoff)
                .when(indexer_not_ready)
                .await?;

        let key_index = account_inclusion_proof
            .authenticator_pubkeys
            .iter()
            .position(|pk| {
                pk.as_ref()
                    .is_some_and(|pk| pk.pk == self.authenticator.offchain_pubkey().pk)
            })
            .ok_or(AuthenticatorError::PublicKeyNotFound)? as u64;
        Ok((
            account_inclusion_proof.inclusion_proof,
            account_inclusion_proof.authenticator_pubkeys,
            key_index,
        ))
    }
}

pub async fn init_shared_components(
    config: &WorldDevClientConfig,
) -> eyre::Result<SharedDevClientComponents> {
    let artifacts = Arc::new(world_id_core::artifacts::embedded::EmbeddedZkArtifacts.cached());
    let oprf_query_mode = config.oprf_query_mode.into();
    let (authenticator, authenticator_private_key) = init_authenticator(
        config.indexer_url.to_owned(),
        config.gateway_url.to_owned(),
        config.world_id_registry_contract,
        &config.config,
        config.anvil,
        artifacts.clone(),
    )
    .await?;
    let authenticator = authenticator.with_oprf_query_mode(oprf_query_mode);

    let signer =
        alloy::signers::local::PrivateKeySigner::from_str(if config.use_hardcoded_rp_signer {
            tracing::info!("using hardcoded RP signer");
            HARDCODED_RP_SIGNER
        } else {
            tracing::info!("using provided private key as signer");
            config.config.taceo_private_key.expose_secret()
        })?;

    Ok(SharedDevClientComponents {
        authenticator,
        signer,
        authenticator_private_key,
        artifacts,
        oprf_query_mode,
    })
}

pub async fn init_authenticator(
    indexer_url: String,
    gateway_url: String,
    world_id_registry_contract: Address,
    config: &DevClientConfig,
    anvil: bool,
    artifacts: Arc<CachedZkArtifactSource>,
) -> eyre::Result<(Authenticator, EdDSAPrivateKey)> {
    let world_config = world_id_primitives::Config::new(
        Some(config.chain_rpc_url.expose_secret().to_string()),
        if anvil { 31_337 } else { 480 },
        world_id_registry_contract,
        world_id_primitives::ServiceEndpoint::direct(indexer_url.clone()),
        world_id_primitives::ServiceEndpoint::direct(gateway_url.clone()),
        config.nodes.clone(),
        config.threshold,
    )
    .context("while creating world config")?;

    tracing::info!("creating account..");
    let seed = [7u8; 32];
    let authenticator =
        Authenticator::init_or_register(&seed, world_config, None, artifacts).await?;
    let authenticator_private_key = EdDSAPrivateKey::from_bytes(seed);
    Ok((authenticator, authenticator_private_key))
}

/// Runs the command of `config` with `dev_client`, `stress-test-oprf` through a delegate if
/// `--stress-test-delegate` is set.
pub async fn run<T: DelegateDevClient>(
    config: WorldDevClientConfig,
    dev_client: T,
) -> eyre::Result<()> {
    match config.stress_test_delegate {
        None => taceo_oprf::dev_client::run(config.config, dev_client).await,
        Some(delegate_service) => {
            run_delegate_stress_test(config.config, &delegate_service, dev_client).await
        }
    }
}

/// Runs `stress-test-oprf` through the delegate endpoint of `delegate_service`, proving every
/// query before it sends the first one.
///
/// The time of a query covers the whole OPRF protocol, init and finish, and the client's check
/// of the OPRF output, which runs whatever `--skip-checks` says.
async fn run_delegate_stress_test<T: DelegateDevClient>(
    config: DevClientConfig,
    delegate_service: &str,
    dev_client: T,
) -> eyre::Result<()> {
    let Command::StressTestOprf(cmd) = &config.command else {
        eyre::bail!("--stress-test-delegate applies only to stress-test-oprf");
    };
    tracing::info!("health check for all nodes...");
    health_checks::services_health_check(&config.nodes, Duration::from_secs(5))
        .await
        .context("while doing health checks")?;

    let private_key = PrivateKeySigner::from_str(config.taceo_private_key.expose_secret())?;
    let provider = ProviderBuilder::new()
        .wallet(EthereumWallet::from(private_key))
        .connect(config.chain_rpc_url.expose_secret())
        .await
        .context("while connecting to RPC")?
        .erased();
    let setup = dev_client.setup_oprf_test(&config, provider).await?;

    let mut rng = rand_chacha::ChaCha12Rng::from_rng(rand::thread_rng())?;
    let queries = (0..cmd.runs)
        .map(|_| dev_client.prepare_delegate_query(&setup, delegate_service, &mut rng))
        .collect::<eyre::Result<Vec<_>>>()?;
    send_delegate_queries(queries, cmd.sequential).await?;
    tracing::info!("delegate stress-test successful");
    Ok(())
}

/// A [`DevClient`] that can send its queries through the delegate endpoints of the `ProveKit`
/// routes.
pub trait DelegateDevClient: DevClient {
    /// Proves a `ProveKit` query for the delegate endpoint of `delegate_service`.
    fn prepare_delegate_query<R: Rng + CryptoRng>(
        &self,
        setup: &Self::Setup,
        delegate_service: &str,
        rng: &mut R,
    ) -> eyre::Result<DelegateQuery<Self::RequestAuth>>;
}

/// A proven query, ready to be sent to the delegate endpoint at `url`.
pub struct DelegateQuery<Auth> {
    pub url: reqwest::Url,
    pub query_hash: ark_babyjubjub::Fq,
    pub blinding_factor: BlindingFactor,
    pub auth: Auth,
}

impl<Auth: Clone + Serialize + 'static> DelegateQuery<Auth> {
    /// Runs the OPRF protocol of the query through its delegate endpoint.
    pub async fn send(self, client: &reqwest::Client) -> eyre::Result<VerifiableOprfOutput> {
        delegate_distributed_oprf(
            &self.url,
            self.query_hash,
            self.blinding_factor,
            *ds::OPRF_PROOF.as_field_element(),
            self.auth,
            client,
        )
        .await
        .with_context(|| format!("while delegating a query to {}", self.url))
    }
}

/// Sends `queries`, all at once unless `sequential`, and logs their times like the init and
/// finish requests of `stress-test-oprf`.
async fn send_delegate_queries<Auth: Clone + Serialize + Send + 'static>(
    queries: Vec<DelegateQuery<Auth>>,
    sequential: bool,
) -> eyre::Result<()> {
    tracing::info!("start sending delegate requests..");
    let n = queries.len();
    let client = reqwest::Client::new();
    let mut tasks = JoinSet::new();
    let mut results = Vec::with_capacity(n);
    let start = Instant::now();
    for query in queries {
        let client = client.clone();
        tasks.spawn(async move {
            let query_start = Instant::now();
            query.send(&client).await?;
            eyre::Ok(query_start.elapsed())
        });
        if sequential {
            results.extend(tasks.join_next().await);
        }
    }
    while let Some(result) = tasks.join_next().await {
        results.push(result);
    }
    let total = start.elapsed();

    let mut durations = Vec::with_capacity(n);
    for result in results {
        match result.map_err(eyre::Report::from).and_then(|result| result) {
            Ok(duration) => durations.push(duration),
            Err(err) => tracing::error!(?err, "got an error during a delegate request"),
        }
    }
    if durations.len() != n {
        eyre::bail!("delegate requests did encounter errors - see logs");
    }
    let avg = durations.iter().sum::<Duration>() / u32::try_from(n.max(1))?;
    let throughput = n as f64 / total.as_secs_f64();
    tracing::info!(
        "delegate req - total time: {total:?} avg: {avg:?} throughput: {throughput} req/s"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use world_id_primitives::{
        oprf::{OprfModule, RpAuth},
        rp::RpId,
    };

    use super::*;

    fn groth16_proof() -> Proof<Bn254> {
        let proof: circom_types::groth16::Proof<Bn254> = serde_json::from_value(serde_json::json!({
            "pi_a": ["1", "2", "1"],
            "pi_b": [
                [
                    "10857046999023057135944570762232829481370756359578518086990519993285655852781",
                    "11559732032986387107991004021392285783925812861821192530917403151452391805634"
                ],
                [
                    "8495653923123431417604973247489272438418190587263600148770280649306958101930",
                    "4082367875863433681332203403145435568316851327593401208105741076214120093531"
                ],
                ["1", "0"]
            ],
            "pi_c": ["1", "2", "1"],
            "protocol": "groth16",
            "curve": "bn128"
        }))
        .unwrap();
        proof.into()
    }

    fn cbor<T: Serialize>(value: &T) -> Vec<u8> {
        let mut bytes = Vec::new();
        ciborium::into_writer(value, &mut bytes).unwrap();
        bytes
    }

    /// The node decodes the inner auth, so the enums must add nothing on the wire.
    #[test]
    fn auth_enums_serialize_as_the_inner_auth() {
        let provekit = CredentialBlindingFactorOprfRequestAuthProveKit {
            groth16_proof: groth16_proof().into(),
            provekit_proof: serde_json::from_value(
                serde_json::json!({ "narg_string": "0102", "hints": "03" }),
            )
            .unwrap(),
            action: ark_babyjubjub::Fq::from(0u64),
            nonce: ark_babyjubjub::Fq::from(1u64),
            merkle_root: ark_babyjubjub::Fq::from(2u64),
            issuer_schema_id: 3,
        };
        let groth16 = CredentialBlindingFactorOprfRequestAuthGroth16 {
            proof: groth16_proof().into(),
            action: provekit.action,
            nonce: provekit.nonce,
            merkle_root: provekit.merkle_root,
            issuer_schema_id: provekit.issuer_schema_id,
        };
        assert_eq!(
            cbor(&CredentialBlindingFactorAuth::ProveKit(provekit.clone())),
            cbor(&provekit)
        );
        assert_eq!(
            cbor(&CredentialBlindingFactorAuth::Groth16(groth16.clone())),
            cbor(&groth16)
        );

        let provekit = NullifierOprfRequestAuthProveKit {
            groth16_proof: groth16_proof().into(),
            provekit_proof: provekit.provekit_proof,
            action: provekit.action,
            nonce: provekit.nonce,
            merkle_root: provekit.merkle_root,
            created_at: 4,
            expires_at: 5,
            rp_id: RpId::new(6),
            rp_auth: RpAuth::Wip101 {
                data: Default::default(),
            },
        };
        let groth16 = NullifierOprfRequestAuthGroth16 {
            proof: groth16_proof().into(),
            action: provekit.action,
            nonce: provekit.nonce,
            merkle_root: provekit.merkle_root,
            created_at: provekit.created_at,
            expires_at: provekit.expires_at,
            signature: None,
            rp_id: provekit.rp_id,
            wip101_data: None,
            rp_signature_verification: None,
        };
        assert_eq!(
            cbor(&NullifierAuth::ProveKit(provekit.clone())),
            cbor(&provekit)
        );
        assert_eq!(
            cbor(&NullifierAuth::Groth16(groth16.clone())),
            cbor(&groth16)
        );
    }

    #[test]
    fn provekit_mode_stress_tests_the_provekit_routes() {
        let routes = [
            (OprfModule::Nullifier, "nullifier_provekit"),
            (OprfModule::Session, "session_provekit"),
            (
                OprfModule::CredentialBlindingFactor,
                "credential_blinding_factor_provekit",
            ),
        ];
        for (module, route) in routes {
            assert_eq!(OprfQueryMode::ProveKit.module(module).to_string(), route);
        }
    }

    #[test]
    fn oprf_query_mode_flag_parses() {
        let parse = |mode: &[&str]| {
            let zero = "0x0000000000000000000000000000000000000000";
            let contracts = [
                "bin",
                "--world-id-registry-contract",
                zero,
                "--oprf-key-registry-contract",
                zero,
            ];
            let args = [&contracts[..], mode, &["test"]].concat();
            WorldDevClientConfig::try_parse_from(args)
        };
        let mode = |mode: &[&str]| OprfQueryMode::from(parse(mode).unwrap().oprf_query_mode);
        assert_eq!(mode(&[]), OprfQueryMode::Groth16);
        assert_eq!(
            mode(&["--oprf-query-mode", "groth16"]),
            OprfQueryMode::Groth16
        );
        assert_eq!(
            mode(&["--oprf-query-mode", "provekit"]),
            OprfQueryMode::ProveKit
        );
        assert!(parse(&["--oprf-query-mode", "v2"]).is_err());
    }
}
