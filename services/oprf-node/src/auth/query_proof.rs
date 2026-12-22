//! Verification of the query proofs of OPRF requests.

use std::{num::NonZeroUsize, sync::Arc, time::Instant};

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

use crate::metrics;

/// The embedded Groth16 verification key of the Circom OPRF Query circuit.
const QUERY_VERIFICATION_KEY: &str = include_str!("../../../../circom/OPRFQuery.vk.json");

/// Verifies the query proofs of requests.
#[derive(Clone)]
pub(crate) struct QueryProofVerifier {
    groth16_vk: Arc<PreparedVerifyingKey<Bn254>>,
    provekit_artifacts: Arc<CachedZkArtifactSource>,
    /// One permit per `ProveKit` verification that may run at once, each on its own blocking
    /// thread.
    pub(super) provekit_slots: Arc<Semaphore>,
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

    /// Checks that `proof` holds for `public_inputs`.
    pub(super) async fn verify(
        &self,
        proof: QueryProof<'_>,
        public_inputs: QueryPublicInputs,
    ) -> Result<(), QueryProofError> {
        match proof {
            QueryProof::Groth16(proof) => self.verify_groth16(proof, public_inputs),
            QueryProof::ProveKit(proof) => self.verify_provekit(proof, public_inputs).await,
        }
    }

    fn verify_groth16(
        &self,
        proof: &Groth16QueryProof,
        public_inputs: QueryPublicInputs,
    ) -> Result<(), QueryProofError> {
        let public = [
            public_inputs.blinded_query.x,
            public_inputs.blinded_query.y,
            public_inputs.merkle_root,
            ark_babyjubjub::Fq::from(TREE_DEPTH as u64),
            public_inputs.oprf_key_id.into(),
            public_inputs.action,
            public_inputs.nonce,
        ];
        let valid = ark_groth16::Groth16::<Bn254>::verify_proof(
            &self.groth16_vk,
            &ark_groth16::Proof::from(proof.clone()),
            &public,
        )
        .expect("We expect that we loaded the correct key");
        if valid {
            Ok(())
        } else {
            Err(QueryProofError::Invalid)
        }
    }

    /// Verifies `proof` on a blocking thread, in one of the verification slots. A request that
    /// arrives when every slot is taken is rejected instead of queueing.
    async fn verify_provekit(
        &self,
        proof: &WhirR1CSProof,
        public_inputs: QueryPublicInputs,
    ) -> Result<(), QueryProofError> {
        let Ok(slot) = Arc::clone(&self.provekit_slots).try_acquire_owned() else {
            metrics::query_proof::inc_provekit_overloaded();
            return Err(QueryProofError::Overloaded);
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
        .context("while verifying a `ProveKit` query proof")?;
        match result {
            Ok(()) => Ok(()),
            Err(ProofError::Verification(_)) => Err(QueryProofError::Invalid),
            Err(err) => Err(QueryProofError::Internal(eyre::Report::from(err))),
        }
    }
}

/// A Groth16 proof of the Circom OPRF Query circuit.
pub(crate) type Groth16QueryProof = circom_types::groth16::Proof<Bn254>;

/// The query proof of a request, in the proof system of its route.
#[derive(Clone, Copy)]
pub(super) enum QueryProof<'a> {
    Groth16(&'a Groth16QueryProof),
    ProveKit(&'a WhirR1CSProof),
}

/// The public inputs of a request's query proof.
#[derive(Debug, Clone, Copy)]
pub(super) struct QueryPublicInputs {
    pub(super) blinded_query: ark_babyjubjub::EdwardsAffine,
    pub(super) merkle_root: ark_babyjubjub::Fq,
    /// The OPRF key the query is for, the `rp_id` public input of the circuits.
    pub(super) oprf_key_id: OprfKeyId,
    pub(super) action: ark_babyjubjub::Fq,
    pub(super) nonce: ark_babyjubjub::Fq,
}

/// Why a request's query proof was not accepted.
#[derive(Debug, thiserror::Error)]
pub(crate) enum QueryProofError {
    #[error("Could not verify query proof")]
    Invalid,
    /// The request was not verified.
    #[error("Every ProveKit verification slot is taken")]
    Overloaded,
    /// A verification failed to complete.
    #[error("Internal error: {0:?}")]
    Internal(#[from] eyre::Report),
}

impl From<&QueryProofError> for WorldIdRequestAuthError {
    fn from(value: &QueryProofError) -> Self {
        match value {
            QueryProofError::Invalid => Self::InvalidQueryProof,
            QueryProofError::Overloaded => Self::Overloaded,
            QueryProofError::Internal(_) => Self::Internal,
        }
    }
}

#[cfg(test)]
mod tests {
    use world_id_primitives::oprf::{WorldIdRequestAuthError, error_codes};

    use super::QueryProofError;

    #[test]
    fn errors_map_to_their_close_codes() {
        let close_codes = [
            (QueryProofError::Invalid, error_codes::INVALID_QUERY_PROOF),
            (QueryProofError::Overloaded, error_codes::OVERLOADED),
            (
                QueryProofError::Internal(eyre::eyre!("verification did not complete")),
                error_codes::INTERNAL,
            ),
        ];
        for (error, close_code) in close_codes {
            assert_eq!(u16::from(WorldIdRequestAuthError::from(&error)), close_code);
        }
    }
}
