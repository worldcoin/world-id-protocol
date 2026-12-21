use std::{num::NonZeroU64, time::Duration};

use alloy::{
    primitives::{Address, Bytes, U256},
    sol_types::SolCall as _,
};
use taceo_nodes_common::web3::{self, erc165::ERC165ConfirmError};
use tracing::instrument;
use world_id_primitives::{
    RequestVersion,
    oprf::{NullifierOprfRequestAuthV1, WorldIdRequestAuthError},
};

use crate::auth::rp_module::{RelyingParty, RpAccountType, wip101::IWIP101::IWIP101Instance};

#[cfg(test)]
pub(crate) mod tests;

/// WIP101-specific authentication failures.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Wip101Error {
    #[error("Auxiliary data must be empty with EOA backed signer")]
    AuxDataOnEoa,
    #[error("Auxiliary data for WIP101 contract too large")]
    AuxDataTooLarge,
    #[error("RP signer is a contract but does not conform to WIP101")]
    IncompatibleRpSigner,
    #[error("Ran into timeout while verifying RP signature")]
    VerificationTimeout,
    #[error("RP signer contract reverted with custom error")]
    CustomRevert,
    #[error("RP signer contract reverts with code: {0:?}")]
    VerificationFailed(Option<U256>),
    #[error(transparent)]
    Internal(#[from] eyre::Report),
}

impl From<&Wip101Error> for WorldIdRequestAuthError {
    fn from(value: &Wip101Error) -> Self {
        match value {
            Wip101Error::AuxDataOnEoa => Self::Wip101AuxDataOnEoa,
            Wip101Error::AuxDataTooLarge => Self::Wip101AuxDataTooLarge,
            Wip101Error::IncompatibleRpSigner => Self::Wip101IncompatibleRpSigner,
            Wip101Error::VerificationTimeout => Self::Wip101VerificationTimeout,
            Wip101Error::CustomRevert => Self::Wip101CustomRevert,
            Wip101Error::VerificationFailed(code) => Self::Wip101VerificationFailed(*code),
            Wip101Error::Internal(_) => Self::Internal,
        }
    }
}

impl From<Wip101Error> for WorldIdRequestAuthError {
    fn from(value: Wip101Error) -> Self {
        Self::from(&value)
    }
}

/// Max size of the auxiliary data according to WIP101.
const MAX_AUX_DATA_SIZE: usize = 1024;

#[allow(
    clippy::unreadable_literal,
    reason = "actually easier to read like this"
)]
const SUCCESS_MAGIC_VALUE: [u8; 4] = 0x35dbc8deu32.to_be_bytes();

alloy::sol!(
   #[sol(rpc)]
  interface IWIP101 is IERC165 {

      error RpInvalidRequest(uint256 code);

      function verifyRpRequest(
          uint8 version,
          uint256 nonce,
          uint64 createdAt,
          uint64 expiresAt,
          uint256 action,
          bytes calldata data
      ) external view returns (bytes4 magicValue);
  }
);

/// The `verifyRpRequest` call for a request with `nonce`, `created_at`, `expires_at`, `action` and
/// auxiliary `data`.
pub(crate) fn verify_rp_request_call(
    nonce: ark_babyjubjub::Fq,
    created_at: u64,
    expires_at: u64,
    action: ark_babyjubjub::Fq,
    data: Bytes,
) -> IWIP101::verifyRpRequestCall {
    IWIP101::verifyRpRequestCall {
        version: RequestVersion::V1 as u8,
        nonce: nonce.into(),
        createdAt: created_at,
        expiresAt: expires_at,
        action: action.into(),
        data,
    }
}

impl RelyingParty {
    pub(crate) async fn verify_wip101(
        &self,
        action: ark_babyjubjub::Fq,
        auth: &NullifierOprfRequestAuthV1,
        rpc_provider: &web3::HttpRpcProvider,
        timeout: Duration,
        gas_limit: NonZeroU64,
    ) -> Result<(), Wip101Error> {
        let data = auth
            .wip101_data
            .clone()
            .map(Bytes::from)
            .unwrap_or_default();
        self.verify_wip101_call(
            verify_rp_request_call(auth.nonce, auth.created_at, auth.expires_at, action, data),
            rpc_provider,
            timeout,
            gas_limit,
        )
        .await
    }

    /// Asks the RP's WIP-101 contract to verify `request`.
    pub(crate) async fn verify_wip101_call(
        &self,
        request: IWIP101::verifyRpRequestCall,
        rpc_provider: &web3::HttpRpcProvider,
        timeout: Duration,
        gas_limit: NonZeroU64,
    ) -> Result<(), Wip101Error> {
        tracing::trace!("RP signer is WIP101");
        if request.data.len() > MAX_AUX_DATA_SIZE {
            return Err(Wip101Error::AuxDataTooLarge);
        }
        let iwip101 = IWIP101Instance::new(self.signer, rpc_provider.inner());
        let wip101_call = iwip101.call_builder(&request).gas(gas_limit.get());

        match tokio::time::timeout(timeout, wip101_call.call())
            .await
            .map_err(|_| Wip101Error::VerificationTimeout)?
        {
            Ok(x) if x == SUCCESS_MAGIC_VALUE => Ok(()),
            Ok(_) => Err(Wip101Error::VerificationFailed(None)),
            Err(
                alloy::contract::Error::UnknownFunction(_)
                | alloy::contract::Error::UnknownSelector(_),
            ) => Err(Wip101Error::IncompatibleRpSigner),
            Err(err) => {
                if let Some(IWIP101::RpInvalidRequest { code }) =
                    err.as_decoded_error::<IWIP101::RpInvalidRequest>()
                {
                    Err(Wip101Error::VerificationFailed(Some(code)))
                } else if let Some(x) = err.as_revert_data() {
                    if x.is_empty() {
                        // empty revert reason - most likely this contract reported it supports WIP101 without actually supporting it
                        Err(Wip101Error::IncompatibleRpSigner)
                    } else {
                        // most likely we got some specific revert reason that was not the agreed RpInvalidRequest
                        Err(Wip101Error::CustomRevert)
                    }
                } else {
                    Err(Wip101Error::Internal(eyre::Report::from(err)))
                }
            }
        }
    }
}

#[instrument(level = "debug", skip_all, fields(signer=%signer))]
pub(crate) async fn account_check(
    signer: Address,
    rpc_provider: &web3::HttpRpcProvider,
) -> eyre::Result<RpAccountType> {
    tracing::trace!("performing wip101 check on {signer}");
    let erc165_check = rpc_provider
        .erc165_supports_interface(signer, [IWIP101::verifyRpRequestCall::SELECTOR])
        .await;
    match erc165_check {
        Ok(()) => Ok(RpAccountType::Contract),
        Err(ERC165ConfirmError::NotAContract) => Ok(RpAccountType::Eoa),
        Err(ERC165ConfirmError::Unsupported) => Ok(RpAccountType::IncompatibleWip101),
        Err(err) => eyre::bail!(err),
    }
}
