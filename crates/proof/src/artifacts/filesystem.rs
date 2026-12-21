use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use crate::{
    EmbeddingSimilarityProver, EmbeddingSimilarityVerifier, OprfNullifierProver,
    OprfNullifierVerifier, OprfQueryProver, OprfQueryVerifier, OwnershipProver, OwnershipVerifier,
    artifacts::{ZkArtifactError, ZkArtifactKind, ZkArtifactSource},
    embedding_similarity_proof::{
        load_embedding_similarity_prover_from_path, load_embedding_similarity_verifier_from_path,
    },
    nullifier_proof::{CircomGroth16Material, load_nullifier_material_from_paths},
    oprf_query_proof::load_query_material_from_paths,
    provekit_oprf_nullifier_proof::{
        load_oprf_nullifier_prover_from_path, load_oprf_nullifier_verifier_from_path,
    },
    provekit_oprf_query_proof::{
        load_oprf_query_prover_from_path, load_oprf_query_verifier_from_path,
    },
};

use crate::ownership_proof::{load_ownership_prover_from_path, load_ownership_verifier_from_path};

/// ZK artifacts loaded from files on disk.
#[derive(Debug, Default, Clone)]
pub struct FileSystemZkArtifacts {
    query_zkey_path: Option<PathBuf>,
    query_graph_path: Option<PathBuf>,
    nullifier_zkey_path: Option<PathBuf>,
    nullifier_graph_path: Option<PathBuf>,
    ownership_prover_path: Option<PathBuf>,
    ownership_verifier_path: Option<PathBuf>,
    embedding_similarity_prover_path: Option<PathBuf>,
    embedding_similarity_verifier_path: Option<PathBuf>,
    oprf_query_prover_path: Option<PathBuf>,
    oprf_query_verifier_path: Option<PathBuf>,
    oprf_nullifier_prover_path: Option<PathBuf>,
    oprf_nullifier_verifier_path: Option<PathBuf>,
}

impl FileSystemZkArtifacts {
    /// Creates an empty filesystem artifact source.
    ///
    /// Use the `with_*` methods to configure the artifacts this source supports.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the query proof zkey and witness graph paths.
    #[must_use]
    pub fn with_query_paths(
        mut self,
        zkey_path: impl Into<PathBuf>,
        graph_path: impl Into<PathBuf>,
    ) -> Self {
        self.query_zkey_path = Some(zkey_path.into());
        self.query_graph_path = Some(graph_path.into());
        self
    }

    /// Sets the nullifier proof zkey and witness graph paths.
    #[must_use]
    pub fn with_nullifier_paths(
        mut self,
        zkey_path: impl Into<PathBuf>,
        graph_path: impl Into<PathBuf>,
    ) -> Self {
        self.nullifier_zkey_path = Some(zkey_path.into());
        self.nullifier_graph_path = Some(graph_path.into());
        self
    }

    /// Sets the ownership proof prover and verifier paths.
    #[must_use]
    pub fn with_ownership_paths(
        mut self,
        prover_path: impl Into<PathBuf>,
        verifier_path: impl Into<PathBuf>,
    ) -> Self {
        self.ownership_prover_path = Some(prover_path.into());
        self.ownership_verifier_path = Some(verifier_path.into());
        self
    }

    /// Sets the embedding similarity proof prover and verifier paths.
    #[must_use]
    pub fn with_embedding_similarity_paths(
        mut self,
        prover_path: impl Into<PathBuf>,
        verifier_path: impl Into<PathBuf>,
    ) -> Self {
        self.embedding_similarity_prover_path = Some(prover_path.into());
        self.embedding_similarity_verifier_path = Some(verifier_path.into());
        self
    }

    /// Sets the Noir OPRF query proof prover and verifier paths.
    #[must_use]
    pub fn with_oprf_query_paths(
        mut self,
        prover_path: impl Into<PathBuf>,
        verifier_path: impl Into<PathBuf>,
    ) -> Self {
        self.oprf_query_prover_path = Some(prover_path.into());
        self.oprf_query_verifier_path = Some(verifier_path.into());
        self
    }

    /// Sets the Noir OPRF nullifier proof prover and verifier paths.
    #[must_use]
    pub fn with_oprf_nullifier_paths(
        mut self,
        prover_path: impl Into<PathBuf>,
        verifier_path: impl Into<PathBuf>,
    ) -> Self {
        self.oprf_nullifier_prover_path = Some(prover_path.into());
        self.oprf_nullifier_verifier_path = Some(verifier_path.into());
        self
    }

    /// Sets the query proof zkey path.
    #[must_use]
    pub fn with_query_zkey_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.query_zkey_path = Some(path.into());
        self
    }

    /// Sets the query proof witness graph path.
    #[must_use]
    pub fn with_query_graph_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.query_graph_path = Some(path.into());
        self
    }

    /// Sets the nullifier proof zkey path.
    #[must_use]
    pub fn with_nullifier_zkey_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.nullifier_zkey_path = Some(path.into());
        self
    }

    /// Sets the nullifier proof witness graph path.
    #[must_use]
    pub fn with_nullifier_graph_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.nullifier_graph_path = Some(path.into());
        self
    }

    /// Sets the ownership proof prover path.
    #[must_use]
    pub fn with_ownership_prover_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ownership_prover_path = Some(path.into());
        self
    }

    /// Sets the ownership proof verifier path.
    #[must_use]
    pub fn with_ownership_verifier_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.ownership_verifier_path = Some(path.into());
        self
    }

    /// Sets the embedding similarity proof prover path.
    #[must_use]
    pub fn with_embedding_similarity_prover_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.embedding_similarity_prover_path = Some(path.into());
        self
    }

    /// Sets the embedding similarity proof verifier path.
    #[must_use]
    pub fn with_embedding_similarity_verifier_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.embedding_similarity_verifier_path = Some(path.into());
        self
    }

    /// Sets the Noir OPRF query proof prover path.
    #[must_use]
    pub fn with_oprf_query_prover_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.oprf_query_prover_path = Some(path.into());
        self
    }

    /// Sets the Noir OPRF query proof verifier path.
    #[must_use]
    pub fn with_oprf_query_verifier_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.oprf_query_verifier_path = Some(path.into());
        self
    }

    /// Sets the Noir OPRF nullifier proof prover path.
    #[must_use]
    pub fn with_oprf_nullifier_prover_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.oprf_nullifier_prover_path = Some(path.into());
        self
    }

    /// Sets the Noir OPRF nullifier proof verifier path.
    #[must_use]
    pub fn with_oprf_nullifier_verifier_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.oprf_nullifier_verifier_path = Some(path.into());
        self
    }
}

impl ZkArtifactSource for FileSystemZkArtifacts {
    fn groth16_oprf_query_material(&self) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        let kind = ZkArtifactKind::QueryMaterial;
        load_query_material_from_paths(
            required_path(&self.query_zkey_path, kind, "query zkey path not set")?,
            required_path(
                &self.query_graph_path,
                kind,
                "query witness graph path not set",
            )?,
        )
        .map(Arc::new)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn groth16_oprf_nullifier_material(
        &self,
    ) -> Result<Arc<CircomGroth16Material>, ZkArtifactError> {
        let kind = ZkArtifactKind::NullifierMaterial;
        load_nullifier_material_from_paths(
            required_path(
                &self.nullifier_zkey_path,
                kind,
                "nullifier zkey path not set",
            )?,
            required_path(
                &self.nullifier_graph_path,
                kind,
                "nullifier witness graph path not set",
            )?,
        )
        .map(Arc::new)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn ownership_prover(&self) -> Result<OwnershipProver, ZkArtifactError> {
        let kind = ZkArtifactKind::OwnershipProver;
        load_ownership_prover_from_path(required_path(
            &self.ownership_prover_path,
            kind,
            "ownership prover path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn ownership_verifier(&self) -> Result<OwnershipVerifier, ZkArtifactError> {
        let kind = ZkArtifactKind::OwnershipVerifier;
        load_ownership_verifier_from_path(required_path(
            &self.ownership_verifier_path,
            kind,
            "ownership verifier path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn embedding_similarity_prover(&self) -> Result<EmbeddingSimilarityProver, ZkArtifactError> {
        let kind = ZkArtifactKind::EmbeddingSimilarityProver;
        load_embedding_similarity_prover_from_path(required_path(
            &self.embedding_similarity_prover_path,
            kind,
            "embedding similarity prover path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn embedding_similarity_verifier(
        &self,
    ) -> Result<EmbeddingSimilarityVerifier, ZkArtifactError> {
        let kind = ZkArtifactKind::EmbeddingSimilarityVerifier;
        load_embedding_similarity_verifier_from_path(required_path(
            &self.embedding_similarity_verifier_path,
            kind,
            "embedding similarity verifier path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn oprf_query_prover(&self) -> Result<OprfQueryProver, ZkArtifactError> {
        let kind = ZkArtifactKind::OprfQueryProver;
        load_oprf_query_prover_from_path(required_path(
            &self.oprf_query_prover_path,
            kind,
            "Noir OPRF query prover path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn oprf_query_verifier(&self) -> Result<OprfQueryVerifier, ZkArtifactError> {
        let kind = ZkArtifactKind::OprfQueryVerifier;
        load_oprf_query_verifier_from_path(required_path(
            &self.oprf_query_verifier_path,
            kind,
            "Noir OPRF query verifier path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn oprf_nullifier_prover(&self) -> Result<OprfNullifierProver, ZkArtifactError> {
        let kind = ZkArtifactKind::OprfNullifierProver;
        load_oprf_nullifier_prover_from_path(required_path(
            &self.oprf_nullifier_prover_path,
            kind,
            "Noir OPRF nullifier prover path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }

    fn oprf_nullifier_verifier(&self) -> Result<OprfNullifierVerifier, ZkArtifactError> {
        let kind = ZkArtifactKind::OprfNullifierVerifier;
        load_oprf_nullifier_verifier_from_path(required_path(
            &self.oprf_nullifier_verifier_path,
            kind,
            "Noir OPRF nullifier verifier path not set",
        )?)
        .map_err(|e| ZkArtifactError::load(kind, e))
    }
}

fn required_path<'a>(
    path: &'a Option<PathBuf>,
    kind: ZkArtifactKind,
    detail: &str,
) -> Result<&'a Path, ZkArtifactError> {
    path.as_deref().ok_or_else(|| ZkArtifactError::NotProvided {
        kind,
        detail: Some(detail.to_owned()),
    })
}
