use alloy::{
    primitives::{Address, U256},
    providers::DynProvider,
};
use ark_ff::PrimeField as _;
use clap::Parser;
use eyre::Context as _;
use rand::{CryptoRng, Rng, SeedableRng as _};
use taceo_oprf::{
    client::{Connector, to_delegate_oprf_url},
    core::oprf::BlindingFactor,
    dev_client::{DevClient, DevClientConfig, StressTestItem, health_checks},
    types::{OprfKeyId, ShareEpoch, api::OprfRequest, async_trait, crypto::OprfPublicKey},
};
use uuid::Uuid;
use world_id_core::{EdDSAPrivateKey, EdDSASignature, FieldElement};
use world_id_oprf_dev_client::{
    CredentialBlindingFactorAuth, DelegateDevClient, DelegateQuery, SharedDevClientComponents,
    WorldDevClientConfig,
};
use world_id_primitives::{
    AuthenticatorPublicKeySet, TREE_DEPTH,
    merkle::MerkleInclusionProof,
    oprf::{
        CredentialBlindingFactorOprfRequestAuthGroth16,
        CredentialBlindingFactorOprfRequestAuthProveKit, OprfModule,
    },
};
use world_id_proof::{
    AuthenticatorProofInput, OprfEntrypoint, OprfQueryMode, artifacts::ZkArtifactSource as _,
};
use world_id_test_utils::anvil::{CredentialSchemaIssuerRegistry, ICredentialSchemaIssuerRegistry};

#[derive(Parser, Debug)]
struct IssuerSchemaConfig {
    /// Issuer schema id of already registered issuer
    #[clap(long, env = "OPRF_DEV_CLIENT_ISSUER_SCHEMA_ID")]
    pub issuer_schema_id: u64,

    /// If set to `true`, will try to create a new OPRF key
    #[clap(long, env = "OPRF_DEV_CLIENT_ISSUER_CREATE_KEY")]
    pub create_key: bool,

    /// The Address of the IssuerSchemaRegistry contract.
    #[clap(long, env = "OPRF_DEV_CLIENT_ISSUER_SCHEMA_REGISTRY_CONTRACT")]
    pub issuer_schema_registry_contract: Address,

    #[clap(flatten)]
    base: WorldDevClientConfig,
}

struct WorldIdIssuerSchemaDevClient {
    issuer_schema_id: u64,
    create_key: bool,
    issuer_schema_registry_contract: Address,
    components: SharedDevClientComponents,
}

#[derive(Clone)]
struct WorldIdIssuerSchemaDevClientSetup {
    issuer_schema_id: u64,
    issuer_schema_oprf_public_key: OprfPublicKey,

    inclusion_proof: MerkleInclusionProof<TREE_DEPTH>,
    key_set: AuthenticatorPublicKeySet,
    key_index: u64,
}

#[async_trait::async_trait]
impl DevClient for WorldIdIssuerSchemaDevClient {
    type Setup = WorldIdIssuerSchemaDevClientSetup;
    type RequestAuth = CredentialBlindingFactorAuth;

    async fn setup_oprf_test(
        &self,
        config: &DevClientConfig,
        provider: DynProvider,
    ) -> eyre::Result<Self::Setup> {
        let signer_address = self.components.signer.address();

        let (inclusion_proof, key_set, key_index) = self
            .components
            .fetch_inclusion_proof()
            .await
            .context("while fetching inclusion proof")?;

        let issuer_schema_oprf_public_key = tokio::time::timeout(
            config.max_wait_time,
            self.setup_issuer(config, signer_address, &provider),
        )
        .await
        .context("cannot setup issuer-schema in time")?
        .context("while setup of issuer-schema")?;

        Ok(WorldIdIssuerSchemaDevClientSetup {
            issuer_schema_id: self.issuer_schema_id,
            issuer_schema_oprf_public_key,
            inclusion_proof,
            key_set,
            key_index,
        })
    }

    async fn run_oprf(
        &self,
        config: &DevClientConfig,
        setup: Self::Setup,
        connector: Connector,
    ) -> eyre::Result<ShareEpoch> {
        let mut rng = rand_chacha::ChaCha12Rng::from_rng(rand::thread_rng())?;

        let authenticator_input = AuthenticatorProofInput::new(
            setup.key_set.clone(),
            setup.inclusion_proof.clone(),
            self.components.authenticator_private_key.clone(),
            setup.key_index,
        );

        let query_material = self.components.artifacts.query_material()?;
        let oprf_entry_point = OprfEntrypoint::new(
            &config.nodes,
            config.threshold,
            &query_material,
            authenticator_input,
            &connector,
        );
        let oprf_entry_point = match self.components.oprf_query_mode {
            OprfQueryMode::Groth16 => oprf_entry_point,
            OprfQueryMode::ProveKit => oprf_entry_point
                .with_provekit_query_proofs(self.components.artifacts.oprf_query_prover()?),
        };

        let (_blinding_factor, share_epoch) = oprf_entry_point
            .gen_credential_blinding_factor(&mut rng, setup.issuer_schema_id)
            .await?;

        Ok(share_epoch)
    }

    /// Runs a credential blinding factor query through the delegate endpoint of
    /// `delegate_service`, the first node by default. Only the `ProveKit` route has one, so the
    /// query carries `ProveKit` query proofs whatever `--oprf-query-mode` says.
    async fn run_delegate_oprf(
        &self,
        config: &DevClientConfig,
        setup: Self::Setup,
        delegate_service: Option<String>,
        client: &reqwest::Client,
    ) -> eyre::Result<ShareEpoch> {
        let delegate_service = match delegate_service {
            Some(service) => service,
            None => config
                .nodes
                .first()
                .ok_or_else(|| eyre::eyre!("no nodes configured"))?
                .clone(),
        };
        let mut rng = rand_chacha::ChaCha12Rng::from_rng(rand::thread_rng())?;
        let output = self
            .prepare_delegate_query(&setup, &delegate_service, &mut rng)?
            .send(client)
            .await?;
        Ok(output.epoch)
    }

    async fn prepare_stress_test_item<R: Rng + CryptoRng + Send>(
        &self,
        setup: &Self::Setup,
        rng: &mut R,
    ) -> eyre::Result<StressTestItem<Self::RequestAuth>> {
        let mode = self.components.oprf_query_mode;
        let query = self.prepare_query(setup, mode, rng)?;

        let request_id = Uuid::new_v4();
        let blinded_query =
            taceo_oprf::core::oprf::client::blind_query(query.query_hash, query.blinding_factor);
        let init_request = OprfRequest {
            request_id,
            blinded_query: blinded_query.blinded_query(),
            auth: query.auth,
        };
        Ok(StressTestItem {
            request_id,
            blinded_query,
            init_request,
            auth_module: mode
                .module(OprfModule::CredentialBlindingFactor)
                .to_string(),
        })
    }

    fn get_oprf_key(&self, setup: &Self::Setup) -> OprfPublicKey {
        setup.issuer_schema_oprf_public_key
    }
    fn get_oprf_key_id(&self, setup: &Self::Setup) -> OprfKeyId {
        OprfKeyId::from(setup.issuer_schema_id)
    }
}

impl DelegateDevClient for WorldIdIssuerSchemaDevClient {
    fn prepare_delegate_query<R: Rng + CryptoRng>(
        &self,
        setup: &Self::Setup,
        delegate_service: &str,
        rng: &mut R,
    ) -> eyre::Result<DelegateQuery<Self::RequestAuth>> {
        let mode = OprfQueryMode::ProveKit;
        let query = self.prepare_query(setup, mode, rng)?;
        Ok(DelegateQuery {
            url: to_delegate_oprf_url(
                delegate_service,
                mode.module(OprfModule::CredentialBlindingFactor),
            )?,
            query_hash: query.query_hash,
            blinding_factor: query.blinding_factor,
            auth: query.auth,
        })
    }
}

impl WorldIdIssuerSchemaDevClient {
    async fn new(config: &IssuerSchemaConfig) -> eyre::Result<Self> {
        let components = world_id_oprf_dev_client::init_shared_components(&config.base).await?;
        Ok(Self {
            issuer_schema_id: config.issuer_schema_id,
            create_key: config.create_key,
            issuer_schema_registry_contract: config.issuer_schema_registry_contract,
            components,
        })
    }

    /// Proves a credential blinding factor query in `mode`.
    fn prepare_query<R: Rng + CryptoRng>(
        &self,
        setup: &WorldIdIssuerSchemaDevClientSetup,
        mode: OprfQueryMode,
        rng: &mut R,
    ) -> eyre::Result<PreparedQuery> {
        let action = FieldElement::ZERO;
        let nonce = FieldElement::random(rng);
        let query_hash = world_id_primitives::authenticator::oprf_query_digest(
            self.components.authenticator.leaf_index(),
            action,
            setup.issuer_schema_id.into(),
        );
        let blinding_factor = BlindingFactor::rand(rng);
        let signature = self.components.authenticator_private_key.sign(*query_hash);

        let auth = generate_oprf_auth_request(
            setup,
            action,
            nonce,
            blinding_factor,
            signature,
            &self.components,
            mode,
        )?;
        Ok(PreparedQuery {
            query_hash: *query_hash,
            blinding_factor,
            auth,
        })
    }

    async fn setup_issuer(
        &self,
        config: &DevClientConfig,
        signer: Address,
        provider: &DynProvider,
    ) -> eyre::Result<OprfPublicKey> {
        if self.create_key {
            tracing::info!("trying to create new issuer: {}", self.issuer_schema_id);
            let credential_schema_issuer_registry = CredentialSchemaIssuerRegistry::new(
                self.issuer_schema_registry_contract,
                provider.clone(),
            );
            let seed = [8u8; 32];
            let issuer_private_key = EdDSAPrivateKey::from_bytes(seed);
            let issuer_public_key = ICredentialSchemaIssuerRegistry::Pubkey {
                x: U256::from_limbs(issuer_private_key.public().pk.x.into_bigint().0),
                y: U256::from_limbs(issuer_private_key.public().pk.y.into_bigint().0),
            };
            let receipt = credential_schema_issuer_registry
                .register(self.issuer_schema_id, issuer_public_key, signer)
                .gas(10000000)
                .send()
                .await?
                .get_receipt()
                .await?;
            if !receipt.status() {
                eyre::bail!("failed to register issuer");
            }
            tracing::info!("registered Issuer with id: {}", self.issuer_schema_id);
        }

        tracing::info!("fetching key from nodes..");
        health_checks::oprf_public_key_from_services(
            OprfKeyId::from(self.issuer_schema_id),
            ShareEpoch::default(),
            &config.nodes,
            config.max_wait_time,
        )
        .await
        .context("while fetching public key from services")
    }
}

/// A proven query, ready to be blinded and sent.
struct PreparedQuery {
    query_hash: ark_babyjubjub::Fq,
    blinding_factor: BlindingFactor,
    auth: CredentialBlindingFactorAuth,
}

fn generate_oprf_auth_request(
    setup: &WorldIdIssuerSchemaDevClientSetup,
    action: FieldElement,
    nonce: FieldElement,
    blinding_factor: BlindingFactor,
    authenticator_signature: EdDSASignature,
    components: &SharedDevClientComponents,
    mode: OprfQueryMode,
) -> eyre::Result<CredentialBlindingFactorAuth> {
    let proofs = world_id_oprf_dev_client::create_query_proofs(
        world_id_oprf_dev_client::CreateQueryProofArgs {
            authenticator_signature,
            action,
            blinding_factor,
            inclusion_proof: setup.inclusion_proof.clone(),
            key_set: setup.key_set.clone(),
            key_index: setup.key_index,
            artifacts: &*components.artifacts,
            mode,
            nonce,
            rp_id: setup.issuer_schema_id,
        },
    )?;
    let merkle_root = *setup.inclusion_proof.root;
    let auth = match proofs.provekit_proof {
        None => {
            CredentialBlindingFactorAuth::Groth16(CredentialBlindingFactorOprfRequestAuthGroth16 {
                proof: proofs.groth16_proof.into(),
                action: *action,
                nonce: *nonce,
                merkle_root,
                issuer_schema_id: setup.issuer_schema_id,
            })
        }
        Some(provekit_proof) => CredentialBlindingFactorAuth::ProveKit(
            CredentialBlindingFactorOprfRequestAuthProveKit {
                groth16_proof: proofs.groth16_proof.into(),
                provekit_proof,
                action: *action,
                nonce: *nonce,
                merkle_root,
                issuer_schema_id: setup.issuer_schema_id,
            },
        ),
    };

    Ok(auth)
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let _guard = telemetry_batteries::init();
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("can install");

    let issuer_config = IssuerSchemaConfig::parse();
    tracing::info!("starting with config: {issuer_config:#?}");

    let dev_client = WorldIdIssuerSchemaDevClient::new(&issuer_config)
        .await
        .context("while creating dev-client")?;

    world_id_oprf_dev_client::run(issuer_config.base, dev_client).await
}
