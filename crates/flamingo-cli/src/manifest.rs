//! `manifest` and `engine-config-hash` commands.

use std::{
    fs::{self, File},
    io::Read as _,
    path::Path,
};

use eyre::{WrapErr as _, bail, ensure};
use sha2::{Digest as _, Sha256, Sha384};
use world_id_flamingo::{
    EngineProviderMetadata, ReleaseManifest, engine_config_hash as config_hash,
    release_manifest::ManifestPayload,
};

use crate::{
    fetch,
    files::{read, replace},
    metadata,
};

/// File `prepare` writes the JWS signing input to.
const SIGNING_INPUT_FILE: &str = "signing_input.txt";
/// File `prepare` writes the signing input's SHA-256 to, the digest a KMS signs.
const DIGEST_FILE: &str = "digest.bin";

/// Checks the payload at `payload_path`, that RPs can fetch metadata from its `iss`, and that its
/// `engine_hash` is the SHA-384 of `worker`,
/// then writes [`SIGNING_INPUT_FILE`] and [`DIGEST_FILE`] into `out_dir`, creating it if needed.
pub fn prepare(payload_path: &Path, kid: &str, worker: &Path, out_dir: &Path) -> eyre::Result<()> {
    let payload: ManifestPayload = serde_json::from_slice(&read(payload_path)?)
        .wrap_err_with(|| format!("parsing {}", payload_path.display()))?;
    let signing_input = ReleaseManifest::signing_input(&payload, kid)
        .wrap_err_with(|| format!("checking {}", payload_path.display()))?;
    fetch::https_metadata_url(&payload.iss)
        .wrap_err_with(|| format!("checking {}", payload_path.display()))?;
    let worker_hash = sha384_file(worker)?;
    ensure!(
        worker_hash == payload.engine_hash,
        "engine_hash {} is not the SHA-384 {} of {}",
        hex::encode(payload.engine_hash),
        hex::encode(worker_hash),
        worker.display()
    );
    fs::create_dir_all(out_dir).wrap_err_with(|| format!("creating {}", out_dir.display()))?;
    replace(&out_dir.join(SIGNING_INPUT_FILE), signing_input.as_bytes())?;
    replace(&out_dir.join(DIGEST_FILE), &Sha256::digest(&signing_input))
}

/// Writes to `out` the manifest assembled from `signing_input_path` and `signature_path`, once it
/// verifies under the active key of the metadata at `metadata_path`.
pub fn assemble(
    signing_input_path: &Path,
    signature_path: &Path,
    metadata_path: &Path,
    out: &Path,
) -> eyre::Result<()> {
    let signing_input = String::from_utf8(read(signing_input_path)?)
        .wrap_err_with(|| format!("reading {}", signing_input_path.display()))?;
    let metadata = metadata::load(metadata_path)?;
    // Editors and shells may append a newline, which base64url never contains.
    let manifest =
        ReleaseManifest::assemble(signing_input.trim_end(), &read(signature_path)?, &metadata)
            .wrap_err("assembling the manifest")?;
    replace(out, manifest.as_jws().as_bytes())
}

/// Checks the manifest at `manifest_path` as an RP does: of `iss`, listed in the metadata and
/// signed by an active key. The metadata is read from `metadata_path`, or fetched from `iss`
/// without one, after the manifest's `iss` is checked. Returns the manifest's `release_hash`.
pub fn verify(
    manifest_path: &Path,
    iss: &str,
    metadata_path: Option<&Path>,
    max_bytes: usize,
) -> eyre::Result<[u8; 32]> {
    let manifest = load(manifest_path)?;
    ensure!(
        manifest.payload().iss == iss,
        "{} is of iss {:?}, not {iss:?}",
        manifest_path.display(),
        manifest.payload().iss
    );
    let metadata = match metadata_path {
        Some(path) => metadata::load(path)?,
        None => EngineProviderMetadata::parse(&fetch::metadata(iss, max_bytes)?)
            .wrap_err("parsing the fetched metadata")?,
    };
    metadata
        .verify_manifest(&manifest, iss)
        .wrap_err_with(|| format!("verifying {}", manifest_path.display()))?;
    let release_hash = manifest.release_hash();
    if !metadata
        .verified_manifests(iss)
        .iter()
        .any(|listed| listed.release_hash() == release_hash)
    {
        bail!(
            "{} is not listed in the metadata, so its release is withdrawn or not yet published",
            manifest_path.display()
        );
    }
    Ok(release_hash)
}

/// The `engine_config_hash` of `pipeline_id` in the manifest at `manifest_path`. The manifest's
/// signature is not checked; run [`verify`] first.
pub fn engine_config_hash(manifest_path: &Path, pipeline_id: u16) -> eyre::Result<String> {
    let manifest = load(manifest_path)?;
    ensure!(
        manifest.pipeline(pipeline_id).is_some(),
        "{} has no pipeline {pipeline_id}",
        manifest_path.display()
    );
    Ok(config_hash(&manifest.release_hash(), pipeline_id).to_string())
}

/// Parses the compact JWS at `path`.
pub fn load(path: &Path) -> eyre::Result<ReleaseManifest> {
    let jws =
        String::from_utf8(read(path)?).wrap_err_with(|| format!("reading {}", path.display()))?;
    ReleaseManifest::from_jws(jws.trim_end())
        .wrap_err_with(|| format!("parsing {}", path.display()))
}

fn sha384_file(path: &Path) -> eyre::Result<[u8; 48]> {
    let context = || format!("hashing {}", path.display());
    let mut file = File::open(path).wrap_err_with(context)?;
    let mut hasher = Sha384::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        match file.read(&mut buffer).wrap_err_with(context)? {
            0 => return Ok(hasher.finalize().into()),
            n => hasher.update(&buffer[..n]),
        }
    }
}
