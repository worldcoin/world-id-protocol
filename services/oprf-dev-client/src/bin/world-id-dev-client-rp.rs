use std::time::{SystemTime, UNIX_EPOCH};

use alloy::{
    primitives::Address,
    providers::DynProvider,
    signers::{SignerSync as _, k256::ecdsa::SigningKey, local::LocalSigner},
};
use ark_ff::UniformRand as _;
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
use world_id_core::{
    EdDSASignature, FieldElement, OprfQueryMode, api_types::AccountInclusionProof,
};
use world_id_oprf_dev_client::{
    DelegateDevClient, DelegateQuery, NullifierAuth, SharedDevClientComponents,
    WorldDevClientConfig,
};
use world_id_primitives::{
    AuthenticatorPublicKeySet, OprfPrefix, OprfPrefixedFieldElement as _, ProofRequest, ProofType,
    RequestItem, RequestVersion, SessionId, SessionRef, TREE_DEPTH,
    merkle::MerkleInclusionProof,
    oprf::{
        NullifierOprfRequestAuthGroth16, NullifierOprfRequestAuthProveKit, OprfModule, RpAuth,
        SessionOprfRequestAuthProveKit,
    },
    rp::RpId,
};
use world_id_test_utils::anvil::RpRegistry;

#[derive(Parser, Debug)]
struct RpConfig {
    /// rp id of already registered rp
    #[clap(long, env = "OPRF_DEV_CLIENT_RP_ID")]
    pub rp_id: u64,

    /// If set to `true`, will try to create a new OPRF key
    #[clap(long, env = "OPRF_DEV_CLIENT_RP_CREATE_KEY")]
    pub create_key: bool,

    /// The Address of the RpRegistry contract.
    #[clap(long, env = "OPRF_DEV_CLIENT_RP_REGISTRY_CONTRACT")]
    pub rp_registry_contract: Address,

    #[clap(flatten)]
    base: WorldDevClientConfig,
}

struct WorldIdRpDevClient {
    rp_id: u64,
    create_key: bool,
    rp_registry_contract: Address,
    components: SharedDevClientComponents,
}

#[derive(Clone)]
struct WorldIdRpDevClientSetup {
    rp_id: RpId,
    rp_oprf_public_key: OprfPublicKey,

    inclusion_proof: MerkleInclusionProof<TREE_DEPTH>,
    key_set: AuthenticatorPublicKeySet,
    key_index: u64,
}

#[async_trait::async_trait]
impl DevClient for WorldIdRpDevClient {
    type Setup = WorldIdRpDevClientSetup;
    type RequestAuth = NullifierAuth;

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

        tracing::info!("fetched data from authenticator");

        let rp_oprf_public_key = tokio::time::timeout(
            config.max_wait_time,
            self.setup_rp(config, signer_address, &provider),
        )
        .await
        .context("cannot setup RP in time")?
        .context("while setup of RP")?;

        Ok(WorldIdRpDevClientSetup {
            rp_id: RpId::from(self.rp_id),
            rp_oprf_public_key,
            inclusion_proof,
            key_set,
            key_index,
        })
    }

    async fn run_oprf(
        &self,
        _: &DevClientConfig,
        setup: Self::Setup,
        _: Connector,
    ) -> eyre::Result<ShareEpoch> {
        let mut rng = rand_chacha::ChaCha12Rng::from_rng(rand::thread_rng())?;
        let proof_request_uniqueness = create_proof_request(
            &setup,
            &self.components.signer,
            OprfModule::Nullifier,
            &mut rng,
        )
        .context("while creating proof request")?;
        let proof_request_session = create_proof_request(
            &setup,
            &self.components.signer,
            OprfModule::Session,
            &mut rng,
        )
        .context("while creating proof request")?;

        let account_inclusion_proof =
            AccountInclusionProof::new(setup.inclusion_proof.clone(), setup.key_set.clone());
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time after epoch")
            .as_secs();

        let (uniquness_nullifier, session_nullifier) = tokio::join!(
            self.components.authenticator.generate_nullifier(
                &proof_request_uniqueness,
                now,
                Some(account_inclusion_proof.clone())
            ),
            self.components.authenticator.generate_nullifier(
                &proof_request_session,
                now,
                Some(account_inclusion_proof),
            )
        );

        let uniqueness_epoch = uniquness_nullifier
            .context("while computing uniqueness")?
            .verifiable_oprf_output
            .epoch;
        let session_epoch = session_nullifier
            .context("while computing uniqueness")?
            .verifiable_oprf_output
            .epoch;

        // this is used to check whether we successfully transitioned to the next epoch so taking the max here is fine
        Ok(ShareEpoch::from(u32::max(
            uniqueness_epoch.into_inner(),
            session_epoch.into_inner(),
        )))
    }

    /// Runs a uniqueness and a session query through the delegate endpoints of
    /// `delegate_service`, the first node by default. Only the `ProveKit` routes have one, so the
    /// queries carry `ProveKit` query proofs whatever `--oprf-query-mode` says.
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
        let uniqueness =
            self.delegate_query(&setup, &delegate_service, OprfModule::Nullifier, &mut rng)?;
        let session =
            self.delegate_query(&setup, &delegate_service, OprfModule::Session, &mut rng)?;
        let (uniqueness, session) = tokio::join!(uniqueness.send(client), session.send(client));
        let uniqueness_epoch = uniqueness.context("while computing uniqueness")?.epoch;
        let session_epoch = session.context("while computing session")?.epoch;

        // this is used to check whether we successfully transitioned to the next epoch so taking the max here is fine
        Ok(ShareEpoch::from(u32::max(
            uniqueness_epoch.into_inner(),
            session_epoch.into_inner(),
        )))
    }

    async fn prepare_stress_test_item<R: Rng + CryptoRng + Send>(
        &self,
        setup: &Self::Setup,
        rng: &mut R,
    ) -> eyre::Result<StressTestItem<Self::RequestAuth>> {
        let module = if rng.r#gen() {
            OprfModule::Nullifier
        } else {
            OprfModule::Session
        };
        let mode = self.components.oprf_query_mode;
        let query = self.prepare_query(setup, module, mode, rng)?;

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
            auth_module: mode.module(module).to_string(),
        })
    }

    fn get_oprf_key(&self, setup: &Self::Setup) -> OprfPublicKey {
        setup.rp_oprf_public_key
    }
    fn get_oprf_key_id(&self, setup: &Self::Setup) -> OprfKeyId {
        OprfKeyId::from(setup.rp_id.into_inner())
    }
}

impl DelegateDevClient for WorldIdRpDevClient {
    /// Proves a uniqueness or a session query, chosen at random.
    fn prepare_delegate_query<R: Rng + CryptoRng>(
        &self,
        setup: &Self::Setup,
        delegate_service: &str,
        rng: &mut R,
    ) -> eyre::Result<DelegateQuery<Self::RequestAuth>> {
        let module = if rng.r#gen() {
            OprfModule::Nullifier
        } else {
            OprfModule::Session
        };
        self.delegate_query(setup, delegate_service, module, rng)
    }
}

impl WorldIdRpDevClient {
    async fn new(config: &RpConfig) -> eyre::Result<Self> {
        let components = world_id_oprf_dev_client::init_shared_components(&config.base).await?;
        Ok(Self {
            create_key: config.create_key,
            rp_id: config.rp_id,
            rp_registry_contract: config.rp_registry_contract,
            components,
        })
    }

    /// Proves a `module` query for the delegate endpoint of `delegate_service`'s `ProveKit` route.
    fn delegate_query<R: Rng + CryptoRng>(
        &self,
        setup: &WorldIdRpDevClientSetup,
        delegate_service: &str,
        module: OprfModule,
        rng: &mut R,
    ) -> eyre::Result<DelegateQuery<NullifierAuth>> {
        let mode = OprfQueryMode::ProveKit;
        let query = self.prepare_query(setup, module, mode, rng)?;
        Ok(DelegateQuery {
            url: to_delegate_oprf_url(delegate_service, mode.module(module))?,
            query_hash: query.query_hash,
            blinding_factor: query.blinding_factor,
            auth: query.auth,
        })
    }

    /// Proves a `module` query in `mode`.
    fn prepare_query<R: Rng + CryptoRng>(
        &self,
        setup: &WorldIdRpDevClientSetup,
        module: OprfModule,
        mode: OprfQueryMode,
        rng: &mut R,
    ) -> eyre::Result<PreparedQuery> {
        let proof_request = create_proof_request(setup, &self.components.signer, module, rng)
            .context("while creating proof request")?;

        let action = proof_request
            .proof_type
            .action()
            .unwrap_or_else(|| FieldElement::random_with_prefix(rng, OprfPrefix::SessionAction));
        let query_hash = world_id_primitives::authenticator::oprf_query_digest(
            self.components.authenticator.leaf_index(),
            action,
            proof_request.rp_id.into(),
        );
        let blinding_factor = BlindingFactor::rand(rng);
        let signature = self.components.authenticator_private_key.sign(*query_hash);

        let auth = generate_oprf_auth_request(
            setup,
            &proof_request,
            action,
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

    async fn setup_rp(
        &self,
        config: &DevClientConfig,
        signer: Address,
        provider: &DynProvider,
    ) -> eyre::Result<OprfPublicKey> {
        if self.create_key {
            tracing::info!("trying to create new RP: {}", self.rp_id);
            let rp_registry = RpRegistry::new(self.rp_registry_contract, provider.clone());
            let receipt = rp_registry
                .register(
                    self.rp_id,
                    signer,
                    signer,
                    "taceo.oprf.dev.client".to_string(),
                )
                .gas(10000000)
                .send()
                .await?
                .get_receipt()
                .await?;
            if !receipt.status() {
                eyre::bail!("failed to register RP");
            }
            tracing::info!("registered RP with id: {}", self.rp_id);
        }
        tracing::info!("fetching key from nodes..");
        health_checks::oprf_public_key_from_services(
            OprfKeyId::from(self.rp_id),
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
    auth: NullifierAuth,
}

fn create_proof_request<R: Rng + CryptoRng>(
    setup: &WorldIdRpDevClientSetup,
    signer: &LocalSigner<SigningKey>,
    auth: OprfModule,
    rng: &mut R,
) -> eyre::Result<ProofRequest> {
    let (proof_type, action, session_id) = match auth {
        OprfModule::Nullifier => {
            // Explicitly set first byte to 0x00 — reserved for nullifier actions
            let mut bytes = [0u8; 32];
            rng.fill(&mut bytes[1..]);
            bytes[0] = 0x00;
            let a = FieldElement::from_be_bytes(&bytes).expect("Works");
            (
                ProofType::Uniqueness { action: a },
                Some(*a),
                SessionRef::None,
            )
        }
        OprfModule::Session => {
            // Session RP signature does NOT include action
            let session_id = SessionId::from_r_seed(
                setup.key_index,
                FieldElement::random(rng),
                FieldElement::random_with_prefix(rng, OprfPrefix::SessionOprfSeed),
            )
            .context("while building SessionId")?;
            (ProofType::Session, None, SessionRef::Existing(session_id))
        }
        _ => unreachable!("only have session and nullifier modules here"),
    };
    let nonce = ark_babyjubjub::Fq::rand(rng);

    let current_timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time after epoch")
        .as_secs();
    let expiration_timestamp = current_timestamp + 300; // 5 minutes from now

    let msg = world_id_primitives::rp::compute_rp_signature_msg(
        nonce,
        current_timestamp,
        expiration_timestamp,
        action,
    );
    let signature = signer.sign_message_sync(&msg)?;

    Ok(ProofRequest {
        id: "test_request".to_string(),
        version: RequestVersion::V1,
        proof_type,
        created_at: current_timestamp,
        expires_at: expiration_timestamp,
        rp_id: setup.rp_id,
        oprf_key_id: OprfKeyId::from(setup.rp_id.into_inner()),
        session_id,
        signature,
        nonce: FieldElement::from(nonce),
        requests: vec![RequestItem {
            identifier: "test_credential".to_string(),
            issuer_schema_id: 1,
            signal: Some(b"my_signal".to_vec()),
            genesis_issued_at_min: None,
            expires_at_min: None,
        }],
        constraints: None,
    })
}

fn generate_oprf_auth_request(
    setup: &WorldIdRpDevClientSetup,
    proof_request: &ProofRequest,
    action: FieldElement,
    blinding_factor: BlindingFactor,
    authenticator_signature: EdDSASignature,
    components: &SharedDevClientComponents,
    mode: OprfQueryMode,
) -> eyre::Result<NullifierAuth> {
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
            nonce: proof_request.nonce,
            rp_id: setup.rp_id.into_inner(),
        },
    )?;

    Ok(nullifier_auth(
        proofs,
        action,
        *setup.inclusion_proof.root,
        proof_request,
    ))
}

fn nullifier_auth(
    proofs: world_id_oprf_dev_client::QueryProofs,
    action: FieldElement,
    merkle_root: ark_babyjubjub::Fq,
    proof_request: &ProofRequest,
) -> NullifierAuth {
    match proofs.provekit_proof {
        None => NullifierAuth::Groth16(NullifierOprfRequestAuthGroth16 {
            proof: proofs.groth16_proof.into(),
            action: *action,
            nonce: *proof_request.nonce,
            merkle_root,
            created_at: proof_request.created_at,
            expires_at: proof_request.expires_at,
            signature: Some(proof_request.signature),
            rp_id: proof_request.rp_id,
            wip101_data: None,
            rp_signature_verification: None,
        }),
        Some(provekit_proof) => {
            let rp_auth = RpAuth::Eoa {
                signature: proof_request.signature,
            };
            if proof_request.proof_type == ProofType::Session {
                NullifierAuth::SessionProveKit(SessionOprfRequestAuthProveKit {
                    groth16_proof: proofs.groth16_proof.into(),
                    provekit_proof,
                    action: *action,
                    nonce: *proof_request.nonce,
                    merkle_root,
                    created_at: proof_request.created_at,
                    expires_at: proof_request.expires_at,
                    rp_id: proof_request.rp_id,
                    rp_auth,
                    signed_action: None,
                })
            } else {
                NullifierAuth::ProveKit(NullifierOprfRequestAuthProveKit {
                    groth16_proof: proofs.groth16_proof.into(),
                    provekit_proof,
                    action: *action,
                    nonce: *proof_request.nonce,
                    merkle_root,
                    created_at: proof_request.created_at,
                    expires_at: proof_request.expires_at,
                    rp_id: proof_request.rp_id,
                    rp_auth,
                })
            }
        }
    }
}

#[tokio::main]
async fn main() -> eyre::Result<()> {
    let _guard = telemetry_batteries::init();
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("can install");

    let rp_config = RpConfig::parse();
    tracing::info!("starting with config: {rp_config:#?}");

    let dev_client = WorldIdRpDevClient::new(&rp_config)
        .await
        .context("while creating dev-client")?;

    world_id_oprf_dev_client::run(rp_config.base, dev_client).await
}
