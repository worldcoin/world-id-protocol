use std::{
    sync::{Arc, PoisonError, RwLock},
    time::Instant,
};

use alloy::{
    primitives::{Address, U160, U256},
    providers::{DynProvider, Failure, MulticallItem as _, Provider as _},
    sol_types::SolError as _,
};
use axum::{
    Json,
    extract::{FromRequestParts, State},
};
use http::{StatusCode, request::Parts};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use world_id_primitives::{
    FieldElement,
    api_types::{
        IndexerErrorCode, IndexerProveKitVerifyRequest, IndexerVerifyInputs, IndexerVerifyResponse,
    },
};
use world_id_proof::{
    ProofError,
    artifacts::ZkArtifactSource,
    circuit_inputs::NoirNullifierProofPublicInputs,
    noir_oprf_nullifier_proof::{OprfNullifierProof, verify_oprf_nullifier_proof},
};
use world_id_registries::{
    world_id::WorldIdRegistry,
    world_id_verifier::{
        CredentialSchemaIssuerRegistry, DeletedId, OprfKeyRegistry, UnknownId,
        WorldIdVerifier::WorldIdVerifierInstance,
    },
};

use crate::{
    config::AppState,
    error::{IndexerErrorBody, IndexerErrorResponse},
    metrics::{METRICS_VERIFY_PROVEKIT_LATENCY_MS, METRICS_VERIFY_PROVEKIT_RESULTS},
};

/// What `/verify/provekit` verifies Noir OPRF Nullifier Proofs with.
#[derive(Clone)]
pub struct ProveKitVerifier {
    /// Holds the embedded OPRF nullifier verifier.
    pub artifacts: Arc<dyn ZkArtifactSource>,
    /// The registries `WorldIDVerifier` read last; replaced when a read finds it has moved.
    pub registries: Arc<RwLock<Registries>>,
    /// One permit per verification in flight, held from the chain read until the ProveKit check
    /// on its blocking thread ends, so it caps RPC reads as well as CPU work.
    pub slots: Arc<Semaphore>,
}

/// The registries `WorldIDVerifier` checks public inputs against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Registries {
    pub world_id: Address,
    pub issuer: Address,
    pub oprf_key: Address,
}

/// Largest request body `/verify/provekit` reads; a proof is about 850 KB as JSON.
pub(crate) const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Verify one Noir OPRF Nullifier Proof with ProveKit against explicit public inputs. UNAUDITED.
///
/// Checks the root, Issuer key, OPRF key and expiration threshold against the same contracts the
/// configured verifier reads. RPs must match these inputs to their expected request and enforce
/// nonce consumption and nullifier uniqueness themselves. This endpoint does not consume proofs.
#[utoipa::path(
    post,
    path = "/verify/provekit",
    request_body = IndexerProveKitVerifyRequest,
    responses(
        (status = 200, body = IndexerVerifyResponse),
        (status = 400, description = "Proof or public inputs rejected", body = IndexerErrorBody),
        (status = 413, description = "Request body is larger than 2 MiB"),
        (status = 500, description = "Verification unavailable", body = IndexerErrorBody),
        (status = 503, description = "Every verification slot is busy", body = IndexerErrorBody),
        (status = 504, description = "Verification timed out", body = IndexerErrorBody),
    ),
    tag = "indexer"
)]
pub(crate) async fn handler(
    State(state): State<AppState>,
    _free: FreeSlot,
    Json(req): Json<IndexerProveKitVerifyRequest>,
) -> Result<Json<IndexerVerifyResponse>, IndexerErrorResponse> {
    let Some(provekit) = state.provekit.as_ref() else {
        return Err(IndexerErrorResponse::not_found());
    };
    let abandoned = AbandonGuard::new();
    let result = verify(provekit, &state.verifier, req).await;
    abandoned.disarm();
    count(
        match result.as_ref().map_err(IndexerErrorResponse::status) {
            Ok(_) => "valid",
            Err(StatusCode::BAD_REQUEST) => "rejected",
            Err(StatusCode::SERVICE_UNAVAILABLE) => "overloaded",
            Err(_) => "error",
        },
    );
    result
}

/// Rejects a request with `503` before its body is read if every slot is busy. `verify` still
/// takes the slot, since another request may take it first.
pub(crate) struct FreeSlot;

impl FromRequestParts<AppState> for FreeSlot {
    type Rejection = IndexerErrorResponse;

    async fn from_request_parts(_: &mut Parts, state: &AppState) -> Result<Self, Self::Rejection> {
        match &state.provekit {
            Some(provekit) if provekit.slots.available_permits() == 0 => {
                count("overloaded");
                Err(IndexerErrorResponse::overloaded())
            }
            _ => Ok(Self),
        }
    }
}

/// Counts a verification as `abandoned` when its handler is dropped before it answers, as on a
/// timeout or a disconnect.
struct AbandonGuard {
    armed: bool,
}

impl AbandonGuard {
    const fn new() -> Self {
        Self { armed: true }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for AbandonGuard {
    fn drop(&mut self) {
        if self.armed {
            count("abandoned");
        }
    }
}

fn count(result: &'static str) {
    ::metrics::counter!(METRICS_VERIFY_PROVEKIT_RESULTS, "result" => result).increment(1);
}

async fn verify(
    provekit: &ProveKitVerifier,
    verifier: &WorldIdVerifierInstance<DynProvider>,
    req: IndexerProveKitVerifyRequest,
) -> Result<Json<IndexerVerifyResponse>, IndexerErrorResponse> {
    // Take the slot before the chain read, so a burst cannot queue unbounded RPC reads or CPU work.
    let slot = Arc::clone(&provekit.slots)
        .try_acquire_owned()
        .map_err(|_| IndexerErrorResponse::overloaded())?;
    let claimed = ClaimedInputs::try_from(&req)?;
    let public = check_onchain_state(provekit, verifier, &req, claimed).await?;
    let proof = OprfNullifierProof {
        proof: req.proof,
        nullifier: claimed.nullifier,
    };
    verify_proof(Arc::clone(&provekit.artifacts), slot, proof, public).await?;
    Ok(Json(IndexerVerifyResponse { valid: true }))
}

/// The request's inputs that are field elements in the circuit.
#[derive(Clone, Copy)]
struct ClaimedInputs {
    nullifier: FieldElement,
    action: FieldElement,
    id_commitment: FieldElement,
    nonce: FieldElement,
    signal_hash: FieldElement,
    merkle_root: FieldElement,
    cred_genesis_issued_at_min: FieldElement,
}

impl TryFrom<&IndexerProveKitVerifyRequest> for ClaimedInputs {
    type Error = IndexerErrorResponse;

    fn try_from(req: &IndexerProveKitVerifyRequest) -> Result<Self, Self::Error> {
        let field = |value: U256| {
            FieldElement::try_from(value)
                .map_err(|_| invalid_proof("Public input is outside the circuit field"))
        };
        let (nullifier, action, id_commitment) = match &req.verification {
            IndexerVerifyInputs::Uniqueness { nullifier, action } => {
                // `WorldIDVerifier.verify` takes only uniqueness actions, whose top byte is 0.
                if (*action >> 248) != U256::ZERO {
                    return Err(invalid_proof("Action is not valid for this proof type"));
                }
                (field(*nullifier)?, field(*action)?, FieldElement::ZERO)
            }
            IndexerVerifyInputs::Session {
                session_id,
                session_nullifier,
            } => {
                // `0` passes the circuit for any World ID, so it would not bind the session.
                if session_id.is_zero() {
                    return Err(invalid_proof("Session commitment is not valid"));
                }
                (
                    session_nullifier.nullifier(),
                    session_nullifier.action(),
                    field(*session_id)?,
                )
            }
        };
        // The verifier rejects a cutoff above u64 before running the proof.
        if req.credential_genesis_issued_at_min > U256::from(u64::MAX) {
            return Err(invalid_proof(
                "Credential genesis issuance lower bound is out of range",
            ));
        }
        Ok(Self {
            nullifier,
            action,
            id_commitment,
            nonce: field(req.nonce)?,
            signal_hash: field(req.signal_hash)?,
            merkle_root: field(req.merkle_root)?,
            cred_genesis_issued_at_min: field(req.credential_genesis_issued_at_min)?,
        })
    }
}

/// Reads the trusted values the proof's public inputs must match, as `WorldIDVerifier` does
/// (WIP-100 §6.7), and returns the full public inputs.
async fn check_onchain_state(
    provekit: &ProveKitVerifier,
    verifier: &WorldIdVerifierInstance<DynProvider>,
    req: &IndexerProveKitVerifyRequest,
    claimed: ClaimedInputs,
) -> Result<NoirNullifierProofPublicInputs, IndexerErrorResponse> {
    let cached = *provekit
        .registries
        .read()
        .unwrap_or_else(PoisonError::into_inner);
    let state = match read_onchain_state(verifier, cached, req).await? {
        Read::Current(state) => state,
        Read::Moved(current) => {
            tracing::warn!(
                ?cached,
                ?current,
                "WorldIDVerifier points at other registries"
            );
            *provekit
                .registries
                .write()
                .unwrap_or_else(PoisonError::into_inner) = current;
            match read_onchain_state(verifier, current, req).await? {
                Read::Current(state) => state,
                Read::Moved(again) => {
                    tracing::error!(?current, ?again, "WorldIDVerifier registries keep moving");
                    return Err(IndexerErrorResponse::internal_server_error());
                }
            }
        }
    };

    if !state.valid_root {
        return Err(invalid_proof("Merkle root is not valid"));
    }
    if state.cred_pk[0].is_zero() || state.cred_pk[1].is_zero() {
        return Err(invalid_proof("Issuer schema is not registered"));
    }
    let now = u64::try_from(state.timestamp).map_err(|_| {
        tracing::error!(timestamp = %state.timestamp, "block timestamp does not fit in u64");
        IndexerErrorResponse::internal_server_error()
    })?;
    check_expiration(req.expires_at_min, state.threshold, now)?;

    Ok(NoirNullifierProofPublicInputs {
        issuer_schema_id: req.issuer_schema_id.into(),
        cred_pk: registry_point("issuer public key", state.cred_pk)?,
        current_timestamp: req.expires_at_min.into(),
        cred_genesis_issued_at_min: claimed.cred_genesis_issued_at_min,
        merkle_root: claimed.merkle_root,
        rp_id: req.rp_id.into(),
        action: claimed.action,
        oprf_pk: registry_point("OPRF public key", state.oprf_pk)?,
        signal_hash: claimed.signal_hash,
        nonce: claimed.nonce,
        id_commitment: claimed.id_commitment,
    })
}

/// The chain state one verification depends on, read in one block.
struct OnchainState {
    valid_root: bool,
    cred_pk: [U256; 2],
    oprf_pk: [U256; 2],
    threshold: U256,
    timestamp: U256,
}

enum Read {
    Current(OnchainState),
    /// The verifier now reads these registries, so the other results are from the wrong ones.
    Moved(Registries),
}

/// Reads the verifier's registries, the state they hold for `req` and the block timestamp with
/// one Multicall3 call, so every value comes from the same block.
async fn read_onchain_state(
    verifier: &WorldIdVerifierInstance<DynProvider>,
    registries: Registries,
    req: &IndexerProveKitVerifyRequest,
) -> Result<Read, IndexerErrorResponse> {
    let provider = verifier.provider();
    let world_id = WorldIdRegistry::new(registries.world_id, provider.clone());
    let issuer = CredentialSchemaIssuerRegistry::new(registries.issuer, provider.clone());
    let oprf_key = OprfKeyRegistry::new(registries.oprf_key, provider.clone());
    let (
        world_id_address,
        issuer_address,
        oprf_key_address,
        threshold,
        valid_root,
        cred_pk,
        oprf_pk,
        timestamp,
    ) = provider
        .multicall()
        .add_call(verifier.getWorldIDRegistry().into_call(true))
        .add_call(verifier.getCredentialSchemaIssuerRegistry().into_call(true))
        .add_call(verifier.getOprfKeyRegistry().into_call(true))
        .add_call(verifier.getMinExpirationThreshold().into_call(true))
        .add_call(world_id.isValidRoot(req.merkle_root).into_call(true))
        .add_call(
            issuer
                .issuerSchemaIdToPubkey(req.issuer_schema_id)
                .into_call(true),
        )
        // The OPRF key ID equals the RP ID, as in `WorldIDVerifier`.
        .add_call(
            oprf_key
                .getOprfPublicKey(U160::from(req.rp_id))
                .into_call(true),
        )
        .get_current_block_timestamp()
        .aggregate3()
        .await
        .map_err(|error| {
            tracing::error!(%error, "Multicall3 read for ProveKit verification failed");
            IndexerErrorResponse::internal_server_error()
        })?;

    let current = Registries {
        world_id: succeeded("WorldIDVerifier.getWorldIDRegistry", world_id_address)?,
        issuer: succeeded(
            "WorldIDVerifier.getCredentialSchemaIssuerRegistry",
            issuer_address,
        )?,
        oprf_key: succeeded("WorldIDVerifier.getOprfKeyRegistry", oprf_key_address)?,
    };
    if current != registries {
        return Ok(Read::Moved(current));
    }
    let cred_pk = succeeded(
        "CredentialSchemaIssuerRegistry.issuerSchemaIdToPubkey",
        cred_pk,
    )?;
    let oprf_pk = oprf_pk.map_err(|failure| {
        if UnknownId::abi_decode(&failure.return_data).is_ok() {
            invalid_proof("RP OPRF key is not available")
        } else if DeletedId::abi_decode(&failure.return_data).is_ok() {
            invalid_proof("RP OPRF key has been deleted")
        } else {
            call_failed("OprfKeyRegistry.getOprfPublicKey", &failure)
        }
    })?;
    Ok(Read::Current(OnchainState {
        valid_root: succeeded("WorldIDRegistry.isValidRoot", valid_root)?,
        cred_pk: [cred_pk.x, cred_pk.y],
        oprf_pk: [oprf_pk.x, oprf_pk.y],
        threshold: succeeded("WorldIDVerifier.getMinExpirationThreshold", threshold)?,
        timestamp: succeeded("Multicall3.getCurrentBlockTimestamp", timestamp)?,
    }))
}

fn succeeded<T>(call: &'static str, result: Result<T, Failure>) -> Result<T, IndexerErrorResponse> {
    result.map_err(|failure| call_failed(call, &failure))
}

fn call_failed(call: &'static str, failure: &Failure) -> IndexerErrorResponse {
    tracing::error!(call, return_data = %failure.return_data, "contract call reverted in Multicall3 read");
    IndexerErrorResponse::internal_server_error()
}

/// Rejects an `expires_at_min` more than `threshold` seconds before the block timestamp `now`, as
/// `WorldIDVerifier` does.
fn check_expiration(
    expires_at_min: u64,
    threshold: U256,
    now: u64,
) -> Result<(), IndexerErrorResponse> {
    // The contract stores the threshold as `uint64`, so a larger value is a broken read.
    let threshold = u64::try_from(threshold).map_err(|_| {
        tracing::error!(%threshold, "expiration threshold does not fit in u64");
        IndexerErrorResponse::internal_server_error()
    })?;
    // The contract adds these as `uint64`, so it reverts where this rejects.
    let Some(oldest_accepted) = expires_at_min.checked_add(threshold) else {
        return Err(invalid_proof(
            "Credential expiration lower bound overflows the verifier's threshold",
        ));
    };
    if oldest_accepted < now {
        return Err(invalid_proof(
            "Credential expiration lower bound is too old",
        ));
    }
    Ok(())
}

/// Runs the CPU-bound ProveKit verification on a blocking thread that holds `slot` until done,
/// even if the request times out first.
async fn verify_proof(
    artifacts: Arc<dyn ZkArtifactSource>,
    slot: OwnedSemaphorePermit,
    proof: OprfNullifierProof,
    public: NoirNullifierProofPublicInputs,
) -> Result<(), IndexerErrorResponse> {
    let verification = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        let started = Instant::now();
        let result = verify_oprf_nullifier_proof(&proof, &public, artifacts.as_ref());
        ::metrics::histogram!(METRICS_VERIFY_PROVEKIT_LATENCY_MS)
            .record(started.elapsed().as_secs_f64() * 1000.0);
        result
    });
    match verification.await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(ProofError::Verification(_))) => Err(invalid_proof("Invalid zero-knowledge proof")),
        Ok(Err(ProofError::ProofInputError(error))) => {
            Err(invalid_proof(&format!("Invalid public input: {error}")))
        }
        Ok(Err(error)) => {
            tracing::error!(%error, "ProveKit verification failed");
            Err(IndexerErrorResponse::internal_server_error())
        }
        Err(panic) => {
            tracing::error!(%panic, "ProveKit verification panicked");
            Err(IndexerErrorResponse::internal_server_error())
        }
    }
}

fn registry_point(
    name: &'static str,
    [x, y]: [U256; 2],
) -> Result<ark_babyjubjub::EdwardsAffine, IndexerErrorResponse> {
    match (FieldElement::try_from(x), FieldElement::try_from(y)) {
        (Ok(x), Ok(y)) => Ok(ark_babyjubjub::EdwardsAffine::new_unchecked(*x, *y)),
        _ => {
            tracing::error!(name, "registry returned a coordinate outside the field");
            Err(IndexerErrorResponse::internal_server_error())
        }
    }
}

fn invalid_proof(reason: &str) -> IndexerErrorResponse {
    IndexerErrorResponse::bad_request(IndexerErrorCode::InvalidProof, reason.to_string())
}

#[cfg(test)]
mod tests;
