//! Authentication for the credential blinding factor OPRF module.
//!
//! Validates that the action is zero, the issuer schema is registered, the
//! Merkle root is valid, and the ZK query proof verifies.

use std::sync::Arc;

use crate::{
    auth::{
        merkle_watcher::{MerkleWatcher, MerkleWatcherError},
        query_proof::{QueryProof, QueryProofError, QueryProofVerifier, QueryPublicInputs},
        schema_issuer_registry_watcher::{
            SchemaIssuerRegistryWatcher, SchemaIssuerRegistryWatcherError,
        },
    },
    metrics::auth_module,
};
use alloy::primitives::U160;
use ark_ff::AdditiveGroup;
use async_trait::async_trait;
use taceo_oprf::types::{
    OprfKeyId,
    api::{OprfRequest, OprfRequestAuthenticator, OprfRequestAuthenticatorError},
};
use tracing::instrument;
use world_id_primitives::{
    FieldElement,
    oprf::{
        CredentialBlindingFactorOprfRequestAuthV1, CredentialBlindingFactorOprfRequestAuthV2,
        WorldIdRequestAuthError,
    },
};

#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialBlindingFactorModuleError {
    #[error("Invalid action - must be 0, was: {0}")]
    InvalidAction(FieldElement),
    #[error(transparent)]
    QueryProof(#[from] QueryProofError),
    #[error(transparent)]
    MerkleWatcher(#[from] Arc<MerkleWatcherError>),
    #[error(transparent)]
    SchemaIssuerRegistry(#[from] Arc<SchemaIssuerRegistryWatcherError>),
}

impl From<&CredentialBlindingFactorModuleError> for WorldIdRequestAuthError {
    fn from(value: &CredentialBlindingFactorModuleError) -> Self {
        match value {
            CredentialBlindingFactorModuleError::InvalidAction(_) => {
                Self::InvalidActionSchemaIssuer
            }
            CredentialBlindingFactorModuleError::QueryProof(e) => Self::from(e),
            CredentialBlindingFactorModuleError::MerkleWatcher(e) => e.as_ref().into(),
            CredentialBlindingFactorModuleError::SchemaIssuerRegistry(e) => e.as_ref().into(),
        }
    }
}

pub(crate) struct CredentialBlindingFactorModuleAuth {
    schema_issuer_registry_watcher: SchemaIssuerRegistryWatcher,
    merkle_watcher: MerkleWatcher,
    query_proof_verifier: QueryProofVerifier,
}

impl CredentialBlindingFactorModuleAuth {
    pub(crate) fn init(
        merkle_watcher: MerkleWatcher,
        schema_issuer_registry_watcher: SchemaIssuerRegistryWatcher,
        query_proof_verifier: QueryProofVerifier,
    ) -> Self {
        Self {
            schema_issuer_registry_watcher,
            merkle_watcher,
            query_proof_verifier,
        }
    }

    /// Authenticates a query of either route and returns the OPRF key of its issuer schema.
    async fn authenticate_query(
        &self,
        query: &CredentialBlindingFactorQuery<'_>,
    ) -> Result<OprfKeyId, CredentialBlindingFactorModuleError> {
        // The action must be 0 for now, which might change in the future.
        if query.action != ark_babyjubjub::Fq::ZERO {
            return Err(CredentialBlindingFactorModuleError::InvalidAction(
                FieldElement::from(query.action),
            ));
        }
        let (issuer_check, merkle_check) = tokio::join!(
            self.schema_issuer_registry_watcher
                .is_valid_issuer(query.issuer_schema_id),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(query.merkle_root))
        );
        // An issuer error is reported over a Merkle root error.
        issuer_check?;
        merkle_check?;

        let oprf_key_id = OprfKeyId::new(U160::from(query.issuer_schema_id));
        self.query_proof_verifier
            .verify(query.proof, query.public_inputs(oprf_key_id))
            .await?;
        Ok(oprf_key_id)
    }
}

#[async_trait]
impl OprfRequestAuthenticator for CredentialBlindingFactorModuleAuth {
    type RequestAuth = CredentialBlindingFactorOprfRequestAuthV1;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        auth_module::inc(
            auth_module::Module::CredentialBlinding,
            auth_module::Version::V1,
        );
        Ok(self
            .authenticate_query(&CredentialBlindingFactorQuery::from(request))
            .await
            .map_err(|err| super::auth_module_error(err, "credential issuer blinding module"))?)
    }
}

/// Authenticates [`CredentialBlindingFactorOprfRequestAuthV2`] requests with the wrapped module.
pub(crate) struct CredentialBlindingFactorModuleAuthV2(
    pub(crate) Arc<CredentialBlindingFactorModuleAuth>,
);

#[async_trait]
impl OprfRequestAuthenticator for CredentialBlindingFactorModuleAuthV2 {
    type RequestAuth = CredentialBlindingFactorOprfRequestAuthV2;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        auth_module::inc(
            auth_module::Module::CredentialBlinding,
            auth_module::Version::V2,
        );
        Ok(self
            .0
            .authenticate_query(&CredentialBlindingFactorQuery::from(request))
            .await
            .map_err(|err| super::auth_module_error(err, "credential issuer blinding module"))?)
    }
}

/// A credential blinding factor query, borrowed from the request of either route.
struct CredentialBlindingFactorQuery<'a> {
    action: ark_babyjubjub::Fq,
    nonce: ark_babyjubjub::Fq,
    merkle_root: ark_babyjubjub::Fq,
    issuer_schema_id: u64,
    blinded_query: ark_babyjubjub::EdwardsAffine,
    proof: QueryProof<'a>,
}

impl CredentialBlindingFactorQuery<'_> {
    /// The public inputs of the query proof, for a query to the issuer schema's `oprf_key_id`.
    fn public_inputs(&self, oprf_key_id: OprfKeyId) -> QueryPublicInputs {
        QueryPublicInputs {
            blinded_query: self.blinded_query,
            merkle_root: self.merkle_root,
            oprf_key_id,
            action: self.action,
            nonce: self.nonce,
        }
    }
}

impl<'a> From<&'a OprfRequest<CredentialBlindingFactorOprfRequestAuthV1>>
    for CredentialBlindingFactorQuery<'a>
{
    fn from(request: &'a OprfRequest<CredentialBlindingFactorOprfRequestAuthV1>) -> Self {
        let auth = &request.auth;
        Self {
            action: auth.action,
            nonce: auth.nonce,
            merkle_root: auth.merkle_root,
            issuer_schema_id: auth.issuer_schema_id,
            blinded_query: request.blinded_query,
            proof: QueryProof::Groth16(&auth.proof),
        }
    }
}

impl<'a> From<&'a OprfRequest<CredentialBlindingFactorOprfRequestAuthV2>>
    for CredentialBlindingFactorQuery<'a>
{
    fn from(request: &'a OprfRequest<CredentialBlindingFactorOprfRequestAuthV2>) -> Self {
        let auth = &request.auth;
        Self {
            action: auth.action,
            nonce: auth.nonce,
            merkle_root: auth.merkle_root,
            issuer_schema_id: auth.issuer_schema_id,
            blinded_query: request.blinded_query,
            proof: QueryProof::ProveKit(&auth.proof),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::large_futures, reason = "Is ok in tests")]

    use std::sync::Arc;

    use alloy::{primitives::Address, providers::mock::Asserter};
    use taceo_oprf::types::api::{OprfRequest, OprfRequestAuthenticator as _};
    use tokio::sync::Semaphore;
    use uuid::Uuid;
    use world_id_primitives::{
        self as primitives, FieldElement,
        oprf::{
            CredentialBlindingFactorOprfRequestAuthV1, CredentialBlindingFactorOprfRequestAuthV2,
        },
    };

    use crate::{
        auth::{
            credential_blinding_factor::{
                CredentialBlindingFactorModuleAuth, CredentialBlindingFactorModuleAuthV2,
            },
            merkle_watcher::MerkleWatcher,
            rp_module,
            schema_issuer_registry_watcher::SchemaIssuerRegistryWatcher,
            tests::{
                AuthModulesTestSetup, OprfRequestAuthTestSetup, SetupKind, auth_hits, hit,
                query_proof_verifier,
            },
        },
        config::WatcherCacheConfig,
    };

    pub(crate) struct CredentialBlindingFactorOprfRequestAuthTestSetup {
        setup: OprfRequestAuthTestSetup,
        request_authenticator: CredentialBlindingFactorModuleAuth,
        request: OprfRequest<CredentialBlindingFactorOprfRequestAuthV1>,
    }

    impl CredentialBlindingFactorOprfRequestAuthTestSetup {
        pub(crate) async fn new() -> eyre::Result<Self> {
            let infra = AuthModulesTestSetup::new(SetupKind::CredentialIssuer).await?;

            let request_authenticator = CredentialBlindingFactorModuleAuth::init(
                infra.merkle_watcher.clone(),
                infra.schema_issuer_registry_watcher.clone(),
                query_proof_verifier(),
            );

            let action = FieldElement::ZERO;

            let bundle = infra
                .setup
                .generate_query_proof(action, infra.setup.issuer_schema_id.into())?;

            let credential_blinding_factor_auth = CredentialBlindingFactorOprfRequestAuthV1 {
                proof: bundle.proof,
                action: *action,
                nonce: bundle.nonce,
                merkle_root: *infra.setup.merkle_inclusion_proof.root,
                issuer_schema_id: infra.setup.issuer_schema_id,
            };

            let request = OprfRequest {
                request_id: Uuid::new_v4(),
                blinded_query: bundle.blinded_query,
                auth: credential_blinding_factor_auth,
            };

            Ok(Self {
                setup: infra.setup,
                request_authenticator,
                request,
            })
        }
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_success() -> eyre::Result<()> {
        let setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup
            .request_authenticator
            .authenticate(&setup.request)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_invalid_merkle_root() -> eyre::Result<()>
    {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.auth.merkle_root = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::INVALID_MERKLE_ROOT
        );
        assert_eq!(auth_error.message(), "invalid merkle root");
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_invalid_schema_issuer_id()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        let unknown_issuer_schema_id = rand::random();
        setup.request.auth.issuer_schema_id = unknown_issuer_schema_id;
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::UNKNOWN_SCHEMA_ISSUER
        );
        assert_eq!(auth_error.message(), "unknown schema issuer id");
        Ok(())
    }

    /// The issuer and the Merkle root are checked concurrently; the issuer error is reported.
    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_issuer_error_wins_over_invalid_merkle_root()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.auth.issuer_schema_id = rand::random();
        setup.request.auth.merkle_root = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::UNKNOWN_SCHEMA_ISSUER
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_invalid_action() -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.auth.action = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::INVALID_ACTION_SCHEMA_ISSUER
        );
        assert_eq!(
            auth_error.message(),
            "invalid action for credential sub blinding factor"
        );
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_invalid_proof() -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.auth.proof.pi_a = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::INVALID_QUERY_PROOF
        );
        assert_eq!(auth_error.message(), "cannot verify query proof");
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_removed_issuer() -> eyre::Result<()> {
        let setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        let deployer = setup.setup.anvil.signer(0)?;
        setup
            .setup
            .anvil
            .remove_issuer(
                setup.setup.credential_schema_issuer_registry,
                deployer.clone(),
                deployer,
                setup.setup.issuer_schema_id,
            )
            .await?;
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::UNKNOWN_SCHEMA_ISSUER
        );
        assert_eq!(auth_error.message(), "unknown schema issuer id");
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_tampered_blinded_query()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.blinded_query = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::INVALID_QUERY_PROOF
        );
        assert_eq!(auth_error.message(), "cannot verify query proof");
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_tampered_nonce() -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
        setup.request.auth.nonce = rand::random();
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(
            auth_error.code(),
            primitives::oprf::error_codes::INVALID_QUERY_PROOF
        );
        assert_eq!(auth_error.message(), "cannot verify query proof");
        Ok(())
    }

    /// A request to either route is counted when it reaches the module, before it is validated.
    #[test]
    fn test_credential_blinding_factor_hit_is_counted_before_validation() {
        let hits = auth_hits(async {
            let rpc_provider: taceo_nodes_common::web3::HttpRpcProvider = Asserter::new().into();
            let v1_route = CredentialBlindingFactorModuleAuth::init(
                MerkleWatcher::init(Address::ZERO, &rpc_provider, WatcherCacheConfig::default()),
                SchemaIssuerRegistryWatcher::init(
                    Address::ZERO,
                    &rpc_provider,
                    WatcherCacheConfig::default(),
                ),
                query_proof_verifier(),
            );
            let nonzero_action = ark_babyjubjub::Fq::from(1u64);
            let rp_request = rp_module::wip101::tests::dummy_auth();
            let v1_request = OprfRequest {
                request_id: Uuid::new_v4(),
                blinded_query: ark_babyjubjub::EdwardsAffine::default(),
                auth: CredentialBlindingFactorOprfRequestAuthV1 {
                    proof: rp_request.proof,
                    action: nonzero_action,
                    nonce: rp_request.nonce,
                    merkle_root: rp_request.merkle_root,
                    issuer_schema_id: 1,
                },
            };
            let v2_request = OprfRequest {
                request_id: Uuid::new_v4(),
                blinded_query: v1_request.blinded_query,
                auth: CredentialBlindingFactorOprfRequestAuthV2 {
                    proof: serde_json::from_value(serde_json::json!({
                        "narg_string": "",
                        "hints": "",
                    }))
                    .expect("valid dummy proof"),
                    action: nonzero_action,
                    nonce: v1_request.auth.nonce,
                    merkle_root: v1_request.auth.merkle_root,
                    issuer_schema_id: 1,
                },
            };

            let auth_error = v1_route
                .authenticate(&v1_request)
                .await
                .expect_err("Should fail");
            assert_eq!(
                auth_error.code(),
                primitives::oprf::error_codes::INVALID_ACTION_SCHEMA_ISSUER
            );
            CredentialBlindingFactorModuleAuthV2(Arc::new(v1_route))
                .authenticate(&v2_request)
                .await
                .expect_err("Should fail");
        });
        assert_eq!(hits, [hit("blinding", "v1"), hit("blinding", "v2")]);
    }

    // ── V2 module (ProveKit query proof) ────────────────────────

    /// The query of a [`CredentialBlindingFactorOprfRequestAuthTestSetup`] with a `ProveKit` query proof,
    /// for the V2 counterpart of its module.
    struct CredentialBlindingFactorTestSetupV2 {
        /// Keeps the chain of the setup running.
        _setup: OprfRequestAuthTestSetup,
        request_authenticator: CredentialBlindingFactorModuleAuthV2,
        request: OprfRequest<CredentialBlindingFactorOprfRequestAuthV2>,
    }

    impl CredentialBlindingFactorTestSetupV2 {
        async fn new() -> eyre::Result<Self> {
            let CredentialBlindingFactorOprfRequestAuthTestSetup {
                setup,
                request_authenticator,
                request: v1_request,
            } = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
            let auth = v1_request.auth;
            let proofs = setup.generate_provekit_query_proof(
                FieldElement::from(auth.action),
                FieldElement::from(auth.issuer_schema_id),
            )?;
            Ok(Self {
                _setup: setup,
                request_authenticator: CredentialBlindingFactorModuleAuthV2(Arc::new(
                    request_authenticator,
                )),
                request: OprfRequest {
                    request_id: Uuid::new_v4(),
                    blinded_query: proofs.blinded_query,
                    auth: CredentialBlindingFactorOprfRequestAuthV2 {
                        proof: proofs.proof,
                        action: auth.action,
                        nonce: auth.nonce,
                        merkle_root: auth.merkle_root,
                        issuer_schema_id: auth.issuer_schema_id,
                    },
                },
            })
        }

        async fn assert_invalid_query_proof(&self) {
            let auth_error = self
                .request_authenticator
                .authenticate(&self.request)
                .await
                .expect_err("Should fail");
            assert_eq!(
                auth_error.code(),
                primitives::oprf::error_codes::INVALID_QUERY_PROOF
            );
            assert_eq!(auth_error.message(), "cannot verify query proof");
        }
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_v2_success() -> eyre::Result<()> {
        let setup = CredentialBlindingFactorTestSetupV2::new().await?;
        setup
            .request_authenticator
            .authenticate(&setup.request)
            .await?;
        Ok(())
    }

    /// A V2 request that arrives while every `ProveKit` verification slot is taken is
    /// rejected, and succeeds once a slot is free.
    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_v2_overloaded() -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupV2::new().await?;
        let slots = Arc::new(Semaphore::new(0));
        Arc::get_mut(&mut setup.request_authenticator.0)
            .expect("the test holds the only reference")
            .query_proof_verifier
            .provekit_slots = Arc::clone(&slots);
        let auth_error = setup
            .request_authenticator
            .authenticate(&setup.request)
            .await
            .expect_err("Should fail");
        assert_eq!(auth_error.code(), primitives::oprf::error_codes::OVERLOADED);
        slots.add_permits(1);
        setup
            .request_authenticator
            .authenticate(&setup.request)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_v2_invalid_provekit_proof()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupV2::new().await?;
        setup.request.auth.proof.narg_string[0] ^= 1;
        setup.assert_invalid_query_proof().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_v2_tampered_blinded_query()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupV2::new().await?;
        setup.request.blinded_query = rand::random();
        setup.assert_invalid_query_proof().await;
        Ok(())
    }
}
