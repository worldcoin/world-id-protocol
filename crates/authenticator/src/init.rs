use alloy::primitives::Address;
use ark_serialize::CanonicalSerialize;
use ruint::aliases::U256;
use world_id_primitives::{AuthenticatorPublicKeySet, PrimitiveError, Signer};

use world_id_registries::world_id::{CreateAccountTypedData, domain, sign_create_account};

use crate::{
    api_types::{
        CreateAccountRequest, EnrollmentAuthorization, GatewayRequestId, GatewayRequestState,
        GatewayStatusResponse,
    },
    error::AuthenticatorError,
    service_client::ServiceClient,
};

pub use world_id_primitives::Config;

/// Represents an account in the process of being initialized,
/// i.e. it is not yet registered in the `WorldIDRegistry` contract.
pub struct InitializingAuthenticator {
    request_id: GatewayRequestId,
    gateway_client: ServiceClient,
    config: Config,
}

impl InitializingAuthenticator {
    /// Returns the gateway request ID for this pending account creation.
    #[must_use]
    pub fn request_id(&self) -> &GatewayRequestId {
        &self.request_id
    }

    /// Creates a new World ID account by adding it to the registry using the gateway.
    ///
    /// # Errors
    /// - See `Signer::from_seed_bytes` for additional error details.
    /// - Will error if the gateway rejects the request or a network error occurs.
    pub(crate) async fn new(
        seed: &[u8],
        config: Config,
        recovery_address: Option<Address>,
        gateway_client: ServiceClient,
    ) -> Result<Self, AuthenticatorError> {
        let signer = Signer::from_seed_bytes(seed)?;

        let mut key_set = AuthenticatorPublicKeySet::default();
        key_set.try_push(signer.offchain_signer_pubkey())?;
        let leaf_hash = key_set.leaf_hash();

        let offchain_pubkey_compressed = {
            let pk = signer.offchain_signer_pubkey().pk;
            let mut compressed_bytes = Vec::new();
            pk.serialize_compressed(&mut compressed_bytes)
                .map_err(|e| PrimitiveError::Serialization(e.to_string()))?;
            U256::from_le_slice(&compressed_bytes)
        };

        let enrollment = CreateAccountTypedData {
            recoveryAddress: recovery_address.unwrap_or_default(),
            authenticatorAddresses: vec![signer.onchain_signer_address()],
            authenticatorPubkeys: vec![offchain_pubkey_compressed],
            offchainSignerCommitment: leaf_hash.into(),
            validUntil: world_id_registries::world_id::enrollment_deadline(),
        };
        let signature = sign_create_account(
            &signer.onchain_signer(),
            &enrollment,
            &domain(config.chain_id(), *config.registry_address()),
        )
        .map_err(|_| AuthenticatorError::Generic("Failed to sign enrollment".into()))?;
        let req = CreateAccountRequest {
            recovery_address,
            authenticator_addresses: enrollment.authenticatorAddresses,
            authenticator_pubkeys: enrollment.authenticatorPubkeys,
            offchain_signer_commitment: enrollment.offchainSignerCommitment,
            authorization: Some(EnrollmentAuthorization {
                valid_until: enrollment.validUntil,
                signatures: vec![signature],
            }),
        };

        let body: GatewayStatusResponse = gateway_client
            .post_json(config.gateway_url(), "/create-account", &req)
            .await?;
        Ok(Self {
            request_id: body.request_id,
            gateway_client,
            config,
        })
    }

    /// Poll the status of the World ID creation request.
    ///
    /// # Errors
    /// - Will error if the network request fails.
    /// - Will error if the gateway returns an error response.
    pub async fn poll_status(&self) -> Result<GatewayRequestState, AuthenticatorError> {
        let path = format!("/status/{}", self.request_id);
        let body: GatewayStatusResponse = self
            .gateway_client
            .get_json(self.config.gateway_url(), &path)
            .await?;
        Ok(body.status)
    }
}
