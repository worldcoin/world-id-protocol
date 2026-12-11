//! This module implements the authentication process for World ID.
//!
//! The MPC nodes use this authentication service to determine whether a user is eligible to
//! compute a nullifier or session identifier.
//!
//! It defines the following sub-modules:
//!
//! - [`credential_blinding_factor`] – implements authentication for OPRF credential blinding factor generation.
//! - [`merkle_watcher`] – validates and caches merkle roots from the `WorldIDRegistry`.
//! - [`nonce_history`] – keeps track of RP nonces in a node-local cache to
//!   detect replays already seen by this process
//! - [`rp_registry_watcher`] – validates and caches registered RPs from the `RpRegistry`.
//! - [`schema_issuer_registry_watcher`] – validates and caches registered Credential Schema Issuers.
//! - [`rp_module`] – unified implementation for session and uniqueness OPRF authentication.

use std::{num::NonZeroUsize, sync::Arc, time::Instant};

use crate::metrics;
use ark_bn254::Bn254;
use ark_groth16::PreparedVerifyingKey;
use circom_types::groth16::VerificationKey;
use eyre::Context as _;
use taceo_oprf::types::OprfKeyId;
use tokio::sync::Semaphore;
use world_id_primitives::{FieldElement, TREE_DEPTH, oprf::WorldIdRequestAuthError};
use world_id_proof::{
    ProofError, WhirR1CSProof,
    artifacts::{
        ZkArtifactSource as _, ZkArtifactSourceExt as _, cached::CachedZkArtifactSource,
        embedded::EmbeddedZkArtifacts,
    },
    noir_oprf_query_proof::{OprfQueryProof, verify_oprf_query_proof},
};

pub(crate) mod credential_blinding_factor;
pub(crate) mod merkle_watcher;
pub(crate) mod nonce_history;
pub(crate) mod rp_module;
pub(crate) mod rp_registry_watcher;
pub(crate) mod schema_issuer_registry_watcher;

/// Maps an auth-module error to its [`WorldIdRequestAuthError`] and logs it:
/// `error!` for internal errors, `warn!` (with `auth_error=true`) for
/// client-attributable auth failures. Requests shed while overloaded are only counted, as
/// logging each would add load.
pub(crate) fn auth_module_error<E>(err: E, module: &str) -> WorldIdRequestAuthError
where
    E: std::fmt::Debug + std::fmt::Display,
    for<'a> WorldIdRequestAuthError: From<&'a E>,
{
    let mapped = WorldIdRequestAuthError::from(&err);
    match mapped {
        WorldIdRequestAuthError::Internal => tracing::error!(?err, "Internal error in {module}"),
        WorldIdRequestAuthError::Overloaded => {}
        _ => tracing::warn!(auth_error = true, ?err, "Error in {module}: {err}"),
    }
    mapped
}

/// The embedded Groth16 verification key of the Circom OPRF Query circuit.
const QUERY_VERIFICATION_KEY: &str = include_str!("../../../circom/OPRFQuery.vk.json");

/// A Groth16 proof of the Circom OPRF Query circuit.
pub(crate) type Groth16QueryProof = circom_types::groth16::Proof<Bn254>;

/// The public inputs of a request's query proofs.
#[derive(Debug, Clone, Copy)]
pub(crate) struct QueryPublicInputs {
    pub(crate) blinded_query: ark_babyjubjub::EdwardsAffine,
    pub(crate) merkle_root: ark_babyjubjub::Fq,
    /// The OPRF key the query is for, the `rp_id` public input of the circuits.
    pub(crate) oprf_key_id: OprfKeyId,
    pub(crate) action: ark_babyjubjub::Fq,
    pub(crate) nonce: ark_babyjubjub::Fq,
}

/// Why the query proofs of a request could not be verified.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QueryProofVerifierError {
    /// Every `ProveKit` verification slot is taken, so the request was not verified.
    #[error("every ProveKit verification slot is taken")]
    Overloaded,
    /// A verification failed to complete.
    #[error(transparent)]
    Internal(#[from] eyre::Report),
}

/// Verifies the query proofs of requests.
#[derive(Clone)]
pub(crate) struct QueryProofVerifier {
    groth16_vk: Arc<PreparedVerifyingKey<Bn254>>,
    provekit_artifacts: Arc<CachedZkArtifactSource>,
    /// One permit per `ProveKit` verification that may run at once, each on its own blocking
    /// thread.
    provekit_slots: Arc<Semaphore>,
}

impl QueryProofVerifier {
    /// Loads the embedded verifiers, so a broken artifact fails startup rather than the first
    /// verification, and allows `max_concurrent_provekit_verifications` `ProveKit` verifications
    /// at once, by default as many as there are CPUs.
    pub(crate) fn load_embedded(
        max_concurrent_provekit_verifications: Option<NonZeroUsize>,
    ) -> eyre::Result<Self> {
        let max_concurrent_provekit_verifications = max_concurrent_provekit_verifications
            .unwrap_or_else(|| {
                std::thread::available_parallelism().unwrap_or_else(|error| {
                    tracing::warn!(
                        %error,
                        "cannot count the CPUs, so only one ProveKit verification runs at once"
                    );
                    NonZeroUsize::MIN
                })
            });
        let groth16_vk = serde_json::from_str::<VerificationKey<Bn254>>(QUERY_VERIFICATION_KEY)
            .context("while parsing the embedded Groth16 query verification key")?;
        let provekit_artifacts = EmbeddedZkArtifacts.cached();
        provekit_artifacts
            .oprf_query_verifier()
            .context("while loading the embedded ProveKit query verifier")?;
        Ok(Self {
            groth16_vk: Arc::new(ark_groth16::prepare_verifying_key(
                &ark_groth16::VerifyingKey::from(groth16_vk),
            )),
            provekit_artifacts: Arc::new(provekit_artifacts),
            provekit_slots: Arc::new(Semaphore::new(max_concurrent_provekit_verifications.get())),
        })
    }

    /// Returns whether the query proofs of a request verify for `public_inputs`: its Groth16
    /// proof and, for a V2 request, its `ProveKit` proof.
    ///
    /// The `ProveKit` proof is verified only if the Groth16 proof is valid, as it is far more
    /// expensive to verify.
    ///
    /// # Errors
    /// Returns [`QueryProofVerifierError::Overloaded`] if a `ProveKit` proof arrives while every
    /// verification slot is taken, and [`QueryProofVerifierError::Internal`] if a verification
    /// fails to complete.
    pub(crate) async fn verify(
        &self,
        groth16_proof: &Groth16QueryProof,
        provekit_proof: Option<&WhirR1CSProof>,
        public_inputs: QueryPublicInputs,
    ) -> Result<bool, QueryProofVerifierError> {
        tracing::trace!("verifying user proof...");
        if !self.verify_groth16(groth16_proof, public_inputs) {
            return Ok(false);
        }
        match provekit_proof {
            None => Ok(true),
            Some(proof) => self.verify_provekit(proof, public_inputs).await,
        }
    }

    fn verify_groth16(&self, proof: &Groth16QueryProof, public_inputs: QueryPublicInputs) -> bool {
        let public = [
            public_inputs.blinded_query.x,
            public_inputs.blinded_query.y,
            public_inputs.merkle_root,
            ark_babyjubjub::Fq::from(TREE_DEPTH as u64),
            public_inputs.oprf_key_id.into(),
            public_inputs.action,
            public_inputs.nonce,
        ];
        ark_groth16::Groth16::<Bn254>::verify_proof(
            &self.groth16_vk,
            &ark_groth16::Proof::from(proof.clone()),
            &public,
        )
        .expect("We expect that we loaded the correct key")
    }

    /// Verifies `proof` on a blocking thread, in one of the verification slots. A request that
    /// arrives when every slot is taken is rejected instead of queueing.
    async fn verify_provekit(
        &self,
        proof: &WhirR1CSProof,
        public_inputs: QueryPublicInputs,
    ) -> Result<bool, QueryProofVerifierError> {
        let Ok(slot) = Arc::clone(&self.provekit_slots).try_acquire_owned() else {
            metrics::query_proof::inc_provekit_overloaded();
            return Err(QueryProofVerifierError::Overloaded);
        };
        let proof = OprfQueryProof {
            proof: proof.clone(),
            q: public_inputs.blinded_query,
        };
        let artifacts = Arc::clone(&self.provekit_artifacts);
        let result = tokio::task::spawn_blocking(move || {
            // Held until the CPU work ends, even if the request is dropped before.
            let _slot = slot;
            let started = Instant::now();
            let result = verify_oprf_query_proof(
                &proof,
                FieldElement::from(public_inputs.merkle_root),
                FieldElement::from(ark_babyjubjub::Fq::from(public_inputs.oprf_key_id)),
                FieldElement::from(public_inputs.action),
                FieldElement::from(public_inputs.nonce),
                artifacts.as_ref(),
            );
            metrics::query_proof::record_provekit_verification(started.elapsed());
            result
        })
        .await
        .context("while verifying a ProveKit query proof")?;
        match result {
            Ok(()) => Ok(true),
            Err(ProofError::Verification(_)) => Ok(false),
            Err(err) => Err(QueryProofVerifierError::Internal(eyre::Report::from(err))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, sync::OnceLock, time::Duration};

    use alloy::{
        node_bindings::AnvilInstance,
        primitives::{Address, U256},
        signers::local::LocalSigner,
    };
    use ark_serialize::CanonicalSerialize;
    use eddsa_babyjubjub::EdDSAPrivateKey;
    use rand::Rng;
    use secrecy::ExposeSecret as _;
    use taceo_nodes_common::web3::{self, HttpRpcProviderBuilder};
    use taceo_oprf::core::oprf::BlindingFactor;
    use world_id_primitives::{
        AuthenticatorPublicKeySet, FieldElement, Signer, TREE_DEPTH, merkle::MerkleInclusionProof,
    };
    use world_id_proof::{
        CircomGroth16Material, WhirR1CSProof,
        artifacts::{
            ZkArtifactSourceExt as _,
            cached::CachedZkArtifactSource,
            embedded::{EmbeddedZkArtifacts, zkeys},
        },
        circuit_inputs::QueryProofCircuitInput,
        noir_oprf_query_proof::generate_oprf_query_proof,
        oprf_query_proof::check_query_input_validity,
    };
    use world_id_test_utils::{
        anvil::TestAnvil,
        fixtures::{self, RpFixture},
        merkle::first_leaf_merkle_path,
    };

    use crate::{
        auth::{
            Groth16QueryProof, QueryProofVerifier, merkle_watcher::MerkleWatcher,
            nonce_history::NonceHistory, rp_module::RpModuleAuthArgs,
            rp_registry_watcher::RpRegistryWatcher,
            schema_issuer_registry_watcher::SchemaIssuerRegistryWatcher,
        },
        config::{BillingContractConfig, WatcherCacheConfig},
    };

    /// The query proof verifier of the node, loaded once per test process, with enough
    /// `ProveKit` verification slots for all tests that run in parallel.
    pub(crate) fn query_proof_verifier() -> QueryProofVerifier {
        static VERIFIER: OnceLock<QueryProofVerifier> = OnceLock::new();
        VERIFIER
            .get_or_init(|| {
                QueryProofVerifier::load_embedded(NonZeroUsize::new(64))
                    .expect("can load verifiers")
            })
            .clone()
    }

    /// The chain of the Billing Contract test nodes accept billing queries for.
    pub(crate) const TEST_BILLING_CHAIN_ID: u64 = 480;
    /// The Billing Contract test nodes accept billing queries for.
    pub(crate) const TEST_BILLING_CONTRACT: Address = Address::repeat_byte(0xb1);

    /// Selects which registry (besides the World ID registry) a test setup deploys.
    #[derive(Clone, Copy)]
    pub(crate) enum SetupKind {
        /// Deploys the RP registry and registers an RP.
        RpModule,
        /// Deploys the credential schema issuer registry and registers an issuer.
        CredentialIssuer,
    }

    pub(crate) struct OprfRequestAuthTestSetup {
        pub(crate) anvil: TestAnvil,
        pub(crate) world_id_registry: Address,
        pub(crate) rp_registry: Address,
        pub(crate) credential_schema_issuer_registry: Address,
        pub(crate) issuer_schema_id: u64,
        pub(crate) rp_fixture: RpFixture,
        pub(crate) merkle_inclusion_proof: MerkleInclusionProof<TREE_DEPTH>,
        pub(crate) key_index: u64,
        pub(crate) key_set: AuthenticatorPublicKeySet,
        pub(crate) signer: Signer,
    }

    pub(crate) fn build_http_provider(anvil: &AnvilInstance) -> web3::HttpRpcProvider {
        HttpRpcProviderBuilder::with_default_values([anvil.endpoint_url()])
            .expect("Can build http provider")
            .environment(taceo_nodes_common::Environment::Dev)
            .chain_id(31_337)
            .wallet(anvil.wallet().expect("Should have signer wallet"))
            .build()
            .expect("can build RPC providers")
    }

    impl OprfRequestAuthTestSetup {
        pub(crate) async fn new(kind: SetupKind) -> eyre::Result<Self> {
            let mut rng = rand::thread_rng();
            let anvil = TestAnvil::spawn_auto_mine_with_multicall3().await?;
            let deployer = anvil.signer(0)?;
            let world_id_registry = anvil.deploy_world_id_registry_v2(deployer.clone()).await?;
            let oprf_key_registry = anvil
                .deploy_mock_oprf_key_registry(deployer.clone())
                .await?;

            let rp_fixture = fixtures::generate_rp_fixture();
            let issuer_schema_id = rng.r#gen::<u64>();

            let mut rp_registry = Address::ZERO;
            let mut credential_schema_issuer_registry = Address::ZERO;
            match kind {
                SetupKind::RpModule => {
                    rp_registry = anvil
                        .deploy_rp_registry(deployer.clone(), oprf_key_registry)
                        .await?;
                    // Register the RP which also triggers a OPRF key-gen.
                    let rp_signer = LocalSigner::from_signing_key(rp_fixture.signing_key.clone());
                    anvil
                        .register_rp(
                            rp_registry,
                            deployer.clone(),
                            rp_fixture.world_rp_id,
                            rp_signer.address(),
                            rp_signer.address(),
                            "taceo.oprf".to_string(),
                        )
                        .await?;
                }
                SetupKind::CredentialIssuer => {
                    credential_schema_issuer_registry = anvil
                        .deploy_credential_schema_issuer_registry(
                            deployer.clone(),
                            oprf_key_registry,
                        )
                        .await?;
                    // Register an issuer which also triggers a OPRF key-gen.
                    let issuer_sk = EdDSAPrivateKey::random(&mut rng);
                    anvil
                        .register_issuer(
                            credential_schema_issuer_registry,
                            deployer.clone(),
                            issuer_schema_id,
                            issuer_sk.public(),
                        )
                        .await?;
                }
            }

            let signer =
                Signer::from_seed_bytes(&rng.r#gen::<[u8; 32]>()).expect("Can build from seed");

            let mut key_set = AuthenticatorPublicKeySet::default();
            key_set.try_push(signer.offchain_signer_pubkey())?;
            let leaf_hash = key_set.leaf_hash();

            let offchain_pubkey_compressed = {
                let pk = signer.offchain_signer_pubkey().pk;
                let mut compressed_bytes = Vec::new();
                pk.serialize_compressed(&mut compressed_bytes)
                    .expect("serialization to succeed");
                U256::from_le_slice(&compressed_bytes)
            };

            let leaf_index = 1;
            let (siblings, root) = first_leaf_merkle_path(leaf_hash);
            let key_index = key_set
                .iter()
                .position(|pk| {
                    pk.as_ref()
                        .is_some_and(|pk| pk.pk == signer.offchain_signer_pubkey().pk)
                })
                .expect("key set contains signer key") as u64;

            anvil
                .create_account(
                    world_id_registry,
                    deployer.clone(),
                    signer.onchain_signer_address(),
                    offchain_pubkey_compressed,
                    leaf_hash.into(),
                )
                .await;

            Ok(Self {
                anvil,
                world_id_registry,
                rp_registry,
                credential_schema_issuer_registry,
                issuer_schema_id,
                rp_fixture,
                merkle_inclusion_proof: MerkleInclusionProof {
                    root,
                    leaf_index,
                    siblings,
                },
                key_index,
                key_set,
                signer,
            })
        }

        /// Generates a valid Groth16 query proof and blinds the query, for a V1 request.
        ///
        /// `action` is the action field element (zero for credential blinding factor,
        /// a valid session/nullifier action for other modules).
        /// `query_origin_id` is the RP ID or issuer schema ID as a [`FieldElement`].
        pub(crate) fn generate_query_proof(
            &self,
            action: FieldElement,
            query_origin_id: FieldElement,
        ) -> eyre::Result<QueryProofBundle> {
            let (input, blinded_query) = self.query_proof_input(action, query_origin_id)?;
            Ok(QueryProofBundle {
                proof: generate_groth16_query_proof(&input)?,
                blinded_query,
                nonce: self.rp_fixture.nonce,
            })
        }

        /// Generates a Groth16 and a `ProveKit` query proof over the same blinded query, for a
        /// V2 request.
        pub(crate) fn generate_v2_query_proofs(
            &self,
            action: FieldElement,
            query_origin_id: FieldElement,
        ) -> eyre::Result<V2QueryProofs> {
            let (input, blinded_query) = self.query_proof_input(action, query_origin_id)?;
            Ok(V2QueryProofs {
                groth16_proof: generate_groth16_query_proof(&input)?,
                provekit_proof: generate_oprf_query_proof(input, test_artifacts())?.proof,
                blinded_query,
            })
        }

        /// The circuit input of the query and the blinded query it proves.
        fn query_proof_input(
            &self,
            action: FieldElement,
            query_origin_id: FieldElement,
        ) -> eyre::Result<(
            QueryProofCircuitInput<TREE_DEPTH>,
            ark_babyjubjub::EdwardsAffine,
        )> {
            let query_blinding_factor = BlindingFactor::rand(&mut rand::thread_rng());

            let query_hash = world_id_primitives::authenticator::oprf_query_digest(
                self.merkle_inclusion_proof.leaf_index,
                action,
                query_origin_id,
            );
            let signature = self
                .signer
                .offchain_signer_private_key()
                .expose_secret()
                .sign(*query_hash);

            let siblings: [ark_babyjubjub::Fq; TREE_DEPTH] =
                self.merkle_inclusion_proof.siblings.map(|s| *s);

            let query_proof_input = QueryProofCircuitInput::<TREE_DEPTH> {
                pk: self.key_set.as_affine_array(),
                pk_index: self.key_index.into(),
                s: signature.s,
                r: signature.r,
                merkle_root: *self.merkle_inclusion_proof.root,
                depth: ark_babyjubjub::Fq::from(TREE_DEPTH as u64),
                mt_index: self.merkle_inclusion_proof.leaf_index.into(),
                siblings,
                beta: query_blinding_factor.beta(),
                rp_id: *query_origin_id,
                action: *action,
                nonce: self.rp_fixture.nonce,
            };
            let _affine = check_query_input_validity(&query_proof_input)?;

            let blinded_request =
                taceo_oprf::core::oprf::client::blind_query(*query_hash, query_blinding_factor);

            Ok((query_proof_input, blinded_request.blinded_query()))
        }
    }

    fn generate_groth16_query_proof(
        input: &QueryProofCircuitInput<TREE_DEPTH>,
    ) -> eyre::Result<Groth16QueryProof> {
        let (proof, _) = groth16_query_material().generate_proof(input, &mut rand::thread_rng())?;
        Ok(Groth16QueryProof::from(proof))
    }

    /// Parsing the embedded zkey is expensive, so it happens once per test process.
    fn groth16_query_material() -> &'static CircomGroth16Material {
        static QUERY_MATERIAL: OnceLock<CircomGroth16Material> = OnceLock::new();
        QUERY_MATERIAL
            .get_or_init(|| zkeys::load_embedded_query_material().expect("Can load query material"))
    }

    /// The artifacts test clients prove with, loaded once per test process.
    fn test_artifacts() -> &'static CachedZkArtifactSource {
        static ARTIFACTS: OnceLock<CachedZkArtifactSource> = OnceLock::new();
        ARTIFACTS.get_or_init(|| EmbeddedZkArtifacts.cached())
    }

    /// Result of [`OprfRequestAuthTestSetup::generate_query_proof`], containing all
    /// outputs needed to construct an [`taceo_oprf::types::api::OprfRequest`].
    pub(crate) struct QueryProofBundle {
        pub(crate) proof: Groth16QueryProof,
        pub(crate) blinded_query: ark_babyjubjub::EdwardsAffine,
        pub(crate) nonce: ark_babyjubjub::Fq,
    }

    /// Result of [`OprfRequestAuthTestSetup::generate_v2_query_proofs`].
    pub(crate) struct V2QueryProofs {
        pub(crate) groth16_proof: Groth16QueryProof,
        pub(crate) provekit_proof: WhirR1CSProof,
        pub(crate) blinded_query: ark_babyjubjub::EdwardsAffine,
    }

    /// Common service-level infrastructure shared across auth module tests.
    ///
    /// Wraps [`OprfRequestAuthTestSetup`] with all initialized watchers and
    /// shared configuration constants, so each module's test setup only needs
    /// to add its own authenticator and request construction logic.
    pub(crate) struct AuthModulesTestSetup {
        pub(crate) setup: OprfRequestAuthTestSetup,
        pub(crate) merkle_watcher: MerkleWatcher,
        pub(crate) rp_registry_watcher: RpRegistryWatcher,
        pub(crate) schema_issuer_registry_watcher: SchemaIssuerRegistryWatcher,
        pub(crate) nonce_history: NonceHistory,
        pub(crate) created_at_max_difference: chrono::Duration,
        pub(crate) expires_at_max_difference: chrono::Duration,
        pub(crate) timeout_external_eth_call: Duration,
        pub(crate) http_rpc_provider: web3::HttpRpcProvider,
    }

    impl AuthModulesTestSetup {
        pub(crate) async fn new(kind: SetupKind) -> eyre::Result<Self> {
            let setup = OprfRequestAuthTestSetup::new(kind).await?;

            let created_at_max_difference = chrono::Duration::seconds(1800);
            let expires_at_max_difference = chrono::Duration::seconds(1800);
            let timeout_external_eth_call = Duration::from_secs(10);

            let http_rpc_provider = build_http_provider(&setup.anvil.instance);

            let merkle_watcher = MerkleWatcher::init(
                setup.world_id_registry,
                &http_rpc_provider,
                WatcherCacheConfig::default(),
            );

            let rp_registry_watcher = RpRegistryWatcher::init(
                setup.rp_registry,
                http_rpc_provider.clone(),
                timeout_external_eth_call,
                WatcherCacheConfig::default(),
            );

            let schema_issuer_registry_watcher = SchemaIssuerRegistryWatcher::init(
                setup.credential_schema_issuer_registry,
                &http_rpc_provider,
                WatcherCacheConfig::default(),
            );

            let nonce_history = NonceHistory::init(
                created_at_max_difference
                    .to_std()
                    .expect("can convert to std")
                    * 2,
            );

            Ok(Self {
                setup,
                merkle_watcher,
                rp_registry_watcher,
                schema_issuer_registry_watcher,
                nonce_history,
                created_at_max_difference,
                expires_at_max_difference,
                timeout_external_eth_call,
                http_rpc_provider,
            })
        }

        pub(crate) fn rp_module_args(&self) -> RpModuleAuthArgs {
            RpModuleAuthArgs {
                merkle_watcher: self.merkle_watcher.clone(),
                rp_registry_watcher: self.rp_registry_watcher.clone(),
                nonce_history: self.nonce_history.clone(),
                created_at_max_difference: self.created_at_max_difference,
                expires_at_max_difference: self.expires_at_max_difference,
                timeout_external_eth_call: self.timeout_external_eth_call,
                wip101_gas_limit: crate::config::WorldOprfNodeConfig::default_wip101_gas_limit(),
                rpc_provider: self.http_rpc_provider.clone(),
                query_proof_verifier: query_proof_verifier(),
                billing: Some(BillingContractConfig::new(
                    TEST_BILLING_CHAIN_ID,
                    TEST_BILLING_CONTRACT,
                )),
            }
        }
    }
}
