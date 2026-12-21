use std::sync::Arc;

use once_cell::sync::OnceCell;

use crate::{
    EmbeddingSimilarityProver, EmbeddingSimilarityVerifier, OprfNullifierProver,
    OprfNullifierVerifier, OprfQueryProver, OprfQueryVerifier, OwnershipProver, OwnershipVerifier,
    artifacts::{ZkArtifactError, ZkArtifactSource},
    nullifier_proof::CircomGroth16Material,
};

/// Caching layer over another [`ZkArtifactSource`].
pub struct CachedZkArtifactSource {
    inner: Arc<dyn ZkArtifactSource>,
    query: OnceCell<Arc<CircomGroth16Material>>,
    nullifier: OnceCell<Arc<CircomGroth16Material>>,
    ownership_prover: OnceCell<OwnershipProver>,
    ownership_verifier: OnceCell<OwnershipVerifier>,
    embedding_similarity_prover: OnceCell<EmbeddingSimilarityProver>,
    embedding_similarity_verifier: OnceCell<EmbeddingSimilarityVerifier>,
    oprf_query_prover: OnceCell<OprfQueryProver>,
    oprf_query_verifier: OnceCell<OprfQueryVerifier>,
    oprf_nullifier_prover: OnceCell<OprfNullifierProver>,
    oprf_nullifier_verifier: OnceCell<OprfNullifierVerifier>,
}

impl CachedZkArtifactSource {
    /// Wraps a source in a caching layer.
    #[must_use]
    pub fn new(inner: impl ZkArtifactSource + 'static) -> Self {
        Self::from_arc(Arc::new(inner))
    }

    /// Wraps an already shared source in a caching layer.
    #[must_use]
    pub fn from_arc(inner: Arc<dyn ZkArtifactSource>) -> Self {
        Self {
            inner,
            query: OnceCell::new(),
            nullifier: OnceCell::new(),
            ownership_prover: OnceCell::new(),
            ownership_verifier: OnceCell::new(),
            embedding_similarity_prover: OnceCell::new(),
            embedding_similarity_verifier: OnceCell::new(),
            oprf_query_prover: OnceCell::new(),
            oprf_query_verifier: OnceCell::new(),
            oprf_nullifier_prover: OnceCell::new(),
            oprf_nullifier_verifier: OnceCell::new(),
        }
    }
}

impl ZkArtifactSource for CachedZkArtifactSource {
    fn groth16_oprf_query_material(&self) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        self.query
            .get_or_try_init(|| self.inner.groth16_oprf_query_material())
            .map(Arc::clone)
    }

    fn groth16_oprf_nullifier_material(
        &self,
    ) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        self.nullifier
            .get_or_try_init(|| self.inner.groth16_oprf_nullifier_material())
            .map(Arc::clone)
    }

    fn ownership_prover(&self) -> Result<OwnershipProver, ZkArtifactError> {
        self.ownership_prover
            .get_or_try_init(|| self.inner.ownership_prover())
            .cloned()
    }

    fn ownership_verifier(&self) -> Result<OwnershipVerifier, ZkArtifactError> {
        self.ownership_verifier
            .get_or_try_init(|| self.inner.ownership_verifier())
            .cloned()
    }

    fn embedding_similarity_prover(&self) -> Result<EmbeddingSimilarityProver, ZkArtifactError> {
        self.embedding_similarity_prover
            .get_or_try_init(|| self.inner.embedding_similarity_prover())
            .cloned()
    }

    fn embedding_similarity_verifier(
        &self,
    ) -> Result<EmbeddingSimilarityVerifier, ZkArtifactError> {
        self.embedding_similarity_verifier
            .get_or_try_init(|| self.inner.embedding_similarity_verifier())
            .cloned()
    }

    fn oprf_query_prover(&self) -> Result<OprfQueryProver, ZkArtifactError> {
        self.oprf_query_prover
            .get_or_try_init(|| self.inner.oprf_query_prover())
            .cloned()
    }

    fn oprf_query_verifier(&self) -> Result<OprfQueryVerifier, ZkArtifactError> {
        self.oprf_query_verifier
            .get_or_try_init(|| self.inner.oprf_query_verifier())
            .cloned()
    }

    fn oprf_nullifier_prover(&self) -> Result<OprfNullifierProver, ZkArtifactError> {
        self.oprf_nullifier_prover
            .get_or_try_init(|| self.inner.oprf_nullifier_prover())
            .cloned()
    }

    fn oprf_nullifier_verifier(&self) -> Result<OprfNullifierVerifier, ZkArtifactError> {
        self.oprf_nullifier_verifier
            .get_or_try_init(|| self.inner.oprf_nullifier_verifier())
            .cloned()
    }
}
