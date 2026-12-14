//! Authentication for the credential blinding factor OPRF module.
//!
//! Validates that the action is zero, the issuer schema is registered, the
//! Merkle root is valid, and the ZK query proof verifies.

use std::sync::Arc;

use crate::{
    auth::{
        Groth16QueryProof, QueryProofVerifier, QueryProofVerifierError, QueryPublicInputs,
        merkle_watcher::{MerkleWatcher, MerkleWatcherError},
        schema_issuer_registry_watcher::{
            SchemaIssuerRegistryWatcher, SchemaIssuerRegistryWatcherError,
        },
    },
    metrics,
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
        CredentialBlindingFactorOprfRequestAuthGroth16,
        CredentialBlindingFactorOprfRequestAuthProveKit, WorldIdRequestAuthError,
    },
};
use world_id_proof::{OprfQueryMode, WhirR1CSProof};

#[derive(Debug, thiserror::Error)]
pub(crate) enum CredentialBlindingFactorModuleError {
    #[error("Invalid action - must be 0, was: {0}")]
    InvalidAction(FieldElement),
    #[error("Could not verify query proof")]
    InvalidQueryProof,
    #[error(transparent)]
    MerkleWatcher(#[from] Arc<MerkleWatcherError>),
    #[error(transparent)]
    SchemaIssuerRegistry(#[from] Arc<SchemaIssuerRegistryWatcherError>),
    #[error("Every ProveKit verification slot is taken")]
    Overloaded,
    /// Internal Error
    #[error("Internal error: {0:?}")]
    Internal(#[from] eyre::Report),
}

impl From<QueryProofVerifierError> for CredentialBlindingFactorModuleError {
    fn from(value: QueryProofVerifierError) -> Self {
        match value {
            QueryProofVerifierError::Overloaded => Self::Overloaded,
            QueryProofVerifierError::Internal(report) => Self::Internal(report),
        }
    }
}

impl From<&CredentialBlindingFactorModuleError> for WorldIdRequestAuthError {
    fn from(value: &CredentialBlindingFactorModuleError) -> Self {
        match value {
            CredentialBlindingFactorModuleError::InvalidAction(_) => {
                Self::InvalidActionSchemaIssuer
            }
            CredentialBlindingFactorModuleError::InvalidQueryProof => Self::InvalidQueryProof,
            CredentialBlindingFactorModuleError::MerkleWatcher(e) => e.as_ref().into(),
            CredentialBlindingFactorModuleError::SchemaIssuerRegistry(e) => e.as_ref().into(),
            CredentialBlindingFactorModuleError::Overloaded => Self::Overloaded,
            CredentialBlindingFactorModuleError::Internal(_) => Self::Internal,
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

    async fn authenticate_inner_groth16(
        &self,
        request: &OprfRequest<CredentialBlindingFactorOprfRequestAuthGroth16>,
    ) -> Result<OprfKeyId, CredentialBlindingFactorModuleError> {
        metrics::auth_module::inc_issuer_blinding(OprfQueryMode::Groth16);
        let auth = &request.auth;
        let oprf_key_id = self
            .check_query(auth.action, auth.issuer_schema_id, auth.merkle_root)
            .await?;
        self.verify_query_proofs(
            &auth.proof,
            None,
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: auth.merkle_root,
                oprf_key_id,
                action: auth.action,
                nonce: auth.nonce,
            },
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Authenticates a `ProveKit` request with the checks of a Groth16 request plus its `ProveKit`
    /// query proof.
    async fn authenticate_inner_provekit(
        &self,
        request: &OprfRequest<CredentialBlindingFactorOprfRequestAuthProveKit>,
    ) -> Result<OprfKeyId, CredentialBlindingFactorModuleError> {
        metrics::auth_module::inc_issuer_blinding(OprfQueryMode::ProveKit);
        let auth = &request.auth;
        let oprf_key_id = self
            .check_query(auth.action, auth.issuer_schema_id, auth.merkle_root)
            .await?;
        self.verify_query_proofs(
            &auth.groth16_proof,
            Some(&auth.provekit_proof),
            QueryPublicInputs {
                blinded_query: request.blinded_query,
                merkle_root: auth.merkle_root,
                oprf_key_id,
                action: auth.action,
                nonce: auth.nonce,
            },
        )
        .await?;
        Ok(oprf_key_id)
    }

    /// Checks that `action` is zero, `issuer_schema_id` is registered and `merkle_root` is valid,
    /// and returns the OPRF key of the issuer schema.
    async fn check_query(
        &self,
        action: ark_babyjubjub::Fq,
        issuer_schema_id: u64,
        merkle_root: ark_babyjubjub::Fq,
    ) -> Result<OprfKeyId, CredentialBlindingFactorModuleError> {
        tracing::trace!("checking that action is 0...");
        // check that the action is valid (must be 0 for now, might change in the future)
        if action != ark_babyjubjub::Fq::ZERO {
            return Err(CredentialBlindingFactorModuleError::InvalidAction(
                FieldElement::from(action),
            ));
        }

        // check that the issuer schema id is valid
        let (issuer_check, merkle_check) = tokio::join!(
            self.schema_issuer_registry_watcher
                .is_valid_issuer(issuer_schema_id),
            self.merkle_watcher
                .ensure_root_valid(FieldElement::from(merkle_root))
        );
        issuer_check?;
        merkle_check?;

        Ok(OprfKeyId::new(U160::from(issuer_schema_id)))
    }

    async fn verify_query_proofs(
        &self,
        groth16_proof: &Groth16QueryProof,
        provekit_proof: Option<&WhirR1CSProof>,
        public_inputs: QueryPublicInputs,
    ) -> Result<(), CredentialBlindingFactorModuleError> {
        let valid = self
            .query_proof_verifier
            .verify(groth16_proof, provekit_proof, public_inputs)
            .await?;
        if !valid {
            return Err(CredentialBlindingFactorModuleError::InvalidQueryProof);
        }
        tracing::trace!("authentication successful!");
        Ok(())
    }
}

#[async_trait]
impl OprfRequestAuthenticator for CredentialBlindingFactorModuleAuth {
    type RequestAuth = CredentialBlindingFactorOprfRequestAuthGroth16;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(self
            .authenticate_inner_groth16(request)
            .await
            .map_err(|err| super::auth_module_error(err, "credential issuer blinding module"))?)
    }
}

/// Authenticates [`CredentialBlindingFactorOprfRequestAuthProveKit`] requests with the wrapped
/// module.
pub(crate) struct CredentialBlindingFactorModuleAuthProveKit(
    pub(crate) Arc<CredentialBlindingFactorModuleAuth>,
);

#[async_trait]
impl OprfRequestAuthenticator for CredentialBlindingFactorModuleAuthProveKit {
    type RequestAuth = CredentialBlindingFactorOprfRequestAuthProveKit;

    #[instrument(level = "debug", skip_all)]
    async fn authenticate(
        &self,
        request: &OprfRequest<Self::RequestAuth>,
    ) -> Result<OprfKeyId, OprfRequestAuthenticatorError> {
        Ok(self
            .0
            .authenticate_inner_provekit(request)
            .await
            .map_err(|err| super::auth_module_error(err, "credential issuer blinding module"))?)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::large_futures, reason = "Is ok in tests")]

    use std::sync::Arc;

    use taceo_oprf::types::api::{OprfRequest, OprfRequestAuthenticator as _};
    use uuid::Uuid;
    use world_id_primitives::{
        self as primitives, FieldElement,
        oprf::{
            CredentialBlindingFactorOprfRequestAuthGroth16,
            CredentialBlindingFactorOprfRequestAuthProveKit,
        },
    };

    use crate::auth::{
        credential_blinding_factor::{
            CredentialBlindingFactorModuleAuth, CredentialBlindingFactorModuleAuthProveKit,
        },
        tests::{AuthModulesTestSetup, OprfRequestAuthTestSetup, SetupKind, query_proof_verifier},
    };

    pub(crate) struct CredentialBlindingFactorOprfRequestAuthTestSetup {
        setup: OprfRequestAuthTestSetup,
        request_authenticator: CredentialBlindingFactorModuleAuth,
        request: OprfRequest<CredentialBlindingFactorOprfRequestAuthGroth16>,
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

            let credential_blinding_factor_auth = CredentialBlindingFactorOprfRequestAuthGroth16 {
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

    // ── `ProveKit` module (Groth16 and `ProveKit` query proofs) ────────────────────────

    /// The query of a [`CredentialBlindingFactorOprfRequestAuthTestSetup`] with both query proofs,
    /// for the `ProveKit` counterpart of its module.
    struct CredentialBlindingFactorTestSetupProveKit {
        /// Keeps the chain of the setup running.
        _setup: OprfRequestAuthTestSetup,
        request_authenticator: CredentialBlindingFactorModuleAuthProveKit,
        request: OprfRequest<CredentialBlindingFactorOprfRequestAuthProveKit>,
    }

    impl CredentialBlindingFactorTestSetupProveKit {
        async fn new() -> eyre::Result<Self> {
            let CredentialBlindingFactorOprfRequestAuthTestSetup {
                setup,
                request_authenticator,
                request: groth16_request,
            } = CredentialBlindingFactorOprfRequestAuthTestSetup::new().await?;
            let auth = groth16_request.auth;
            let proofs = setup.generate_provekit_query_proofs(
                FieldElement::from(auth.action),
                FieldElement::from(auth.issuer_schema_id),
            )?;
            Ok(Self {
                _setup: setup,
                request_authenticator: CredentialBlindingFactorModuleAuthProveKit(Arc::new(
                    request_authenticator,
                )),
                request: OprfRequest {
                    request_id: Uuid::new_v4(),
                    blinded_query: proofs.blinded_query,
                    auth: CredentialBlindingFactorOprfRequestAuthProveKit {
                        groth16_proof: proofs.groth16_proof,
                        provekit_proof: proofs.provekit_proof,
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
    async fn test_credential_blinding_factor_oprf_req_auth_provekit_success() -> eyre::Result<()> {
        let setup = CredentialBlindingFactorTestSetupProveKit::new().await?;
        setup
            .request_authenticator
            .authenticate(&setup.request)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_provekit_invalid_provekit_proof()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupProveKit::new().await?;
        setup.request.auth.provekit_proof.narg_string[0] ^= 1;
        setup.assert_invalid_query_proof().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_provekit_invalid_groth16_proof()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupProveKit::new().await?;
        setup.request.auth.groth16_proof.pi_a = rand::random();
        setup.assert_invalid_query_proof().await;
        Ok(())
    }

    #[tokio::test]
    async fn test_credential_blinding_factor_oprf_req_auth_provekit_tampered_blinded_query()
    -> eyre::Result<()> {
        let mut setup = CredentialBlindingFactorTestSetupProveKit::new().await?;
        setup.request.blinded_query = rand::random();
        setup.assert_invalid_query_proof().await;
        Ok(())
    }
}
