//! `metadata` commands, which edit an Engine Provider metadata file in place.

use std::{fs::OpenOptions, io::Write as _, path::Path};

use eyre::WrapErr as _;
use p256::pkcs8::DecodePublicKey as _;
use world_id_flamingo::{EngineProviderMetadata, ReleaseStatus, release_manifest::ReleaseKeyJwk};

use crate::{
    files::{read, replace},
    manifest,
};

/// Creates `path` with empty metadata, unless a file is there.
pub fn init(path: &Path) -> eyre::Result<()> {
    let json = EngineProviderMetadata::new().to_json(usize::MAX)?;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .and_then(|mut file| file.write_all(&json))
        .wrap_err_with(|| format!("creating {}", path.display()))
}

/// Parses the metadata file at `path`.
pub fn load(path: &Path) -> eyre::Result<EngineProviderMetadata> {
    EngineProviderMetadata::parse(&read(path)?)
        .wrap_err_with(|| format!("parsing {}", path.display()))
}

/// Applies `change` to the metadata at `path` and writes the result back, unless `change` fails or
/// the result is above `max_bytes`.
pub fn edit(
    path: &Path,
    max_bytes: usize,
    change: impl FnOnce(&mut EngineProviderMetadata) -> eyre::Result<()>,
) -> eyre::Result<()> {
    let mut metadata = load(path)?;
    change(&mut metadata).wrap_err_with(|| format!("updating {}", path.display()))?;
    let json = metadata
        .to_json(max_bytes)
        .wrap_err_with(|| format!("updating {}", path.display()))?;
    replace(path, &json)
}

/// Lists the manifest at `manifest_path`, a new release of `iss`.
pub fn add_manifest(
    metadata: &mut EngineProviderMetadata,
    manifest_path: &Path,
    iss: &str,
) -> eyre::Result<()> {
    Ok(metadata.add_manifest(&manifest::load(manifest_path)?, iss)?)
}

/// Adds the release key `kid` from the `SubjectPublicKeyInfo` DER at `spki_path`.
pub fn add_release_key(
    metadata: &mut EngineProviderMetadata,
    spki_path: &Path,
    kid: &str,
    status: ReleaseStatus,
) -> eyre::Result<()> {
    let jwk = jwk_from_spki(&read(spki_path)?, kid)
        .wrap_err_with(|| format!("reading {}", spki_path.display()))?;
    Ok(metadata.add_release_key(jwk, status)?)
}

/// The JWK with `kid` of a P-256 public key in `SubjectPublicKeyInfo` DER, as
/// `aws kms get-public-key` returns it for an `ECC_NIST_P256` key.
fn jwk_from_spki(spki: &[u8], kid: &str) -> eyre::Result<ReleaseKeyJwk> {
    let key = p256::PublicKey::from_public_key_der(spki)
        .map_err(|_| eyre::eyre!("not a P-256 SubjectPublicKeyInfo in DER"))?;
    Ok(ReleaseKeyJwk {
        key: jose_jwk::Key::Ec(key.into()),
        prm: jose_jwk::Parameters {
            kid: Some(kid.to_owned()),
            ..jose_jwk::Parameters::default()
        },
    })
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;

    use super::*;

    /// The DER prefix of a P-256 `SubjectPublicKeyInfo`, before the uncompressed point.
    const P256_SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";

    #[test]
    fn converts_a_p256_spki_to_a_jwk_of_the_same_key() {
        let key = SigningKey::from_bytes(&[0x11; 32].into()).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let spki = [
            hex::decode(P256_SPKI_PREFIX).unwrap(),
            point.as_bytes().to_vec(),
        ]
        .concat();

        let jwk = jwk_from_spki(&spki, "release-1").unwrap();
        assert_eq!(jwk.prm.kid.as_deref(), Some("release-1"));
        let verifying_key = world_id_flamingo::release_manifest::verifying_key(&jwk).unwrap();
        assert_eq!(&verifying_key, key.verifying_key());

        assert!(jwk_from_spki(&spki[..spki.len() - 1], "release-1").is_err());
        assert!(jwk_from_spki(point.as_bytes(), "release-1").is_err());
    }
}
