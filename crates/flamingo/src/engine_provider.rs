//! Engine Provider metadata (WIP-201 §4.4.5).

use serde::{Deserialize, Serialize};

use crate::release_manifest::{
    ManifestError, ManifestPayload, ReleaseKeyJwk, ReleaseManifest, verifying_key,
};

/// Path of the Engine Provider metadata file, relative to `iss`.
pub const METADATA_PATH: &str = "/.well-known/world-id-engine.json";

/// An Engine Provider's metadata file at `<iss>` + [`METADATA_PATH`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineProviderMetadata {
    /// Schema version; MUST be `1`.
    pub version: u32,
    /// The provider's release keys.
    pub release_keys: Vec<ReleaseKey>,
    /// The release manifests the provider offers, each a compact JWS.
    pub manifests: Vec<String>,
}

/// A release key entry of [`EngineProviderMetadata`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseKey {
    /// The P-256 public key.
    pub jwk: ReleaseKeyJwk,
    /// Whether the key may be relied on.
    pub status: ReleaseStatus,
}

/// Status of a release key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseStatus {
    /// In use.
    Active,
    /// No longer in use.
    Retired,
    /// Must not be trusted.
    Revoked,
}

impl EngineProviderMetadata {
    /// Empty metadata of schema version `1`, to which a provider adds its first release key.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            version: 1,
            release_keys: Vec::new(),
            manifests: Vec::new(),
        }
    }

    /// Parses the metadata file and checks its `version`.
    ///
    /// # Errors
    /// Fails for invalid JSON or a `version` other than `1`.
    pub fn parse(json: &[u8]) -> Result<Self, ManifestError> {
        let metadata: Self =
            serde_json::from_slice(json).map_err(|_| ManifestError::Malformed("metadata"))?;
        if metadata.version != 1 {
            return Err(ManifestError::Invalid("metadata version"));
        }
        Ok(metadata)
    }

    /// The release key with `kid` if it is active. None if several keys share `kid`, so a
    /// duplicate entry can never override a revoked one.
    #[must_use]
    pub fn active_key(&self, kid: &str) -> Option<&ReleaseKeyJwk> {
        let mut keys = self
            .release_keys
            .iter()
            .filter(|k| k.jwk.prm.kid.as_deref() == Some(kid));
        match (keys.next(), keys.next()) {
            (Some(key), None) if key.status == ReleaseStatus::Active => Some(&key.jwk),
            _ => None,
        }
    }

    /// The listed manifests of `iss`, the issuer the file was fetched for, that parse and
    /// verify under an active release key.
    #[must_use]
    pub fn verified_manifests(&self, iss: &str) -> Vec<ReleaseManifest> {
        self.manifests
            .iter()
            .filter_map(|m| ReleaseManifest::from_jws(m).ok())
            .filter(|m| self.verify_manifest(m, iss).is_ok())
            .collect()
    }

    /// Checks that `manifest` is of `iss` and verifies under the active release key its `kid`
    /// names, as an RP must before relying on it (WIP-201 §4.4.3 item 4), and returns its payload.
    ///
    /// # Errors
    /// [`ManifestError::IssuerMismatch`] for another `iss`, [`ManifestError::NoActiveKey`] if no
    /// active key has the `kid`, and [`ManifestError::SignatureInvalid`] if it does not verify.
    pub fn verify_manifest<'m>(
        &self,
        manifest: &'m ReleaseManifest,
        iss: &str,
    ) -> Result<&'m ManifestPayload, ManifestError> {
        if manifest.payload().iss != iss {
            return Err(ManifestError::IssuerMismatch);
        }
        let key = self
            .active_key(manifest.kid())
            .ok_or(ManifestError::NoActiveKey)?;
        manifest.verify(key)
    }

    /// Adds the public P-256 release key `jwk` with `status`. A key is added before the first
    /// release it signs.
    ///
    /// # Errors
    /// [`ManifestError::PrivateKey`] for a JWK with `d`, [`ManifestError::Invalid`] for a missing
    /// or blank `kid`, [`ManifestError::Duplicate`] for a listed `kid`, and
    /// [`ManifestError::Malformed`] for a key that is not P-256.
    pub fn add_release_key(
        &mut self,
        jwk: ReleaseKeyJwk,
        status: ReleaseStatus,
    ) -> Result<(), ManifestError> {
        if matches!(&jwk.key, jose_jwk::Key::Ec(ec) if ec.d.is_some()) {
            return Err(ManifestError::PrivateKey);
        }
        let kid = jwk.prm.kid.as_deref().unwrap_or_default();
        if kid.trim().is_empty() {
            return Err(ManifestError::Invalid("kid"));
        }
        if self.release_key_mut(kid).is_some() {
            return Err(ManifestError::Duplicate("release key kid"));
        }
        verifying_key(&jwk)?;
        self.release_keys.push(ReleaseKey { jwk, status });
        Ok(())
    }

    /// Sets the status of the release key `kid`, e.g. to retire or revoke it. A revoked key stays
    /// revoked, since RPs may already have stopped trusting it.
    ///
    /// # Errors
    /// [`ManifestError::UnknownKey`] if no key has `kid`, and [`ManifestError::RevokedKey`] to
    /// move a revoked key to another status.
    pub fn set_key_status(
        &mut self,
        kid: &str,
        status: ReleaseStatus,
    ) -> Result<(), ManifestError> {
        let key = self.release_key_mut(kid).ok_or(ManifestError::UnknownKey)?;
        if key.status == ReleaseStatus::Revoked && status != ReleaseStatus::Revoked {
            return Err(ManifestError::RevokedKey);
        }
        key.status = status;
        Ok(())
    }

    /// Lists `manifest`, a new release of `expected_iss`, after checking it with
    /// [`Self::verify_manifest`]. Its `version` must be greater than every listed manifest's.
    ///
    /// Release succession (WIP-201 §4.4.4 item 2) is not checked: the Engine Provider enforces
    /// it for its own pipelines.
    ///
    /// # Errors
    /// Any error of [`Self::verify_manifest`]; [`ManifestError::Malformed`] if a listed manifest
    /// does not parse, [`ManifestError::IssuerMismatch`] if one is of another `iss`,
    /// [`ManifestError::Duplicate`] if one has the same `release_hash`, and
    /// [`ManifestError::StaleVersion`] if one has a `version` at least as high.
    pub fn add_manifest(
        &mut self,
        manifest: &ReleaseManifest,
        expected_iss: &str,
    ) -> Result<(), ManifestError> {
        self.verify_manifest(manifest, expected_iss)?;
        let listed = self.listed_manifests()?;
        if listed.iter().any(|m| m.payload().iss != expected_iss) {
            return Err(ManifestError::IssuerMismatch);
        }
        if listed
            .iter()
            .any(|m| m.release_hash() == manifest.release_hash())
        {
            return Err(ManifestError::Duplicate("manifest"));
        }
        if listed
            .iter()
            .any(|m| m.payload().version >= manifest.payload().version)
        {
            return Err(ManifestError::StaleVersion);
        }
        self.manifests.push(manifest.as_jws().to_owned());
        Ok(())
    }

    /// Removes every manifest with `release_hash`, which withdraws its release.
    ///
    /// # Errors
    /// [`ManifestError::Malformed`] if a listed manifest does not parse, and
    /// [`ManifestError::NotListed`] if none has `release_hash`.
    pub fn remove_manifest(&mut self, release_hash: &[u8; 32]) -> Result<(), ManifestError> {
        let listed = self.listed_manifests()?;
        let before = self.manifests.len();
        let mut keep = listed.iter().map(|m| m.release_hash() != *release_hash);
        self.manifests.retain(|_| keep.next().unwrap_or(true));
        if self.manifests.len() == before {
            return Err(ManifestError::NotListed);
        }
        Ok(())
    }

    /// Checks what a provider must publish: version `1`, public P-256 release keys with distinct,
    /// non-blank `kid`s, and manifests that all parse, are of one `iss`, have distinct
    /// `release_hash`es and verify under their listed key, whatever its status, as a Flamingo host
    /// requires. [`Self::parse`] does not check this, since RPs skip bad entries instead.
    ///
    /// # Errors
    /// [`ManifestError::Invalid`] for another version or a blank `kid`,
    /// [`ManifestError::Duplicate`] for a repeated `kid` or `release_hash`,
    /// [`ManifestError::Malformed`] for a key or manifest that does not parse,
    /// [`ManifestError::IssuerMismatch`] for manifests of different issuers,
    /// [`ManifestError::UnknownKey`] for a manifest whose `kid` no key has, and
    /// [`ManifestError::SignatureInvalid`] for one that does not verify under its key.
    pub fn validate(&self) -> Result<(), ManifestError> {
        if self.version != 1 {
            return Err(ManifestError::Invalid("metadata version"));
        }
        let mut kids = std::collections::HashSet::new();
        for key in &self.release_keys {
            let kid = key.jwk.prm.kid.as_deref().unwrap_or_default();
            if kid.trim().is_empty() {
                return Err(ManifestError::Invalid("kid"));
            }
            if !kids.insert(kid) {
                return Err(ManifestError::Duplicate("release key kid"));
            }
            verifying_key(&key.jwk)?;
        }
        let listed = self.listed_manifests()?;
        let mut release_hashes = std::collections::HashSet::new();
        for manifest in &listed {
            if manifest.payload().iss != listed[0].payload().iss {
                return Err(ManifestError::IssuerMismatch);
            }
            if !release_hashes.insert(manifest.release_hash()) {
                return Err(ManifestError::Duplicate("manifest"));
            }
            let key = self
                .release_keys
                .iter()
                .find(|k| k.jwk.prm.kid.as_deref() == Some(manifest.kid()))
                .ok_or(ManifestError::UnknownKey)?;
            manifest.verify(&key.jwk)?;
        }
        Ok(())
    }

    /// The metadata file as pretty-printed JSON, which [`Self::parse`] reads back, once it passes
    /// [`Self::validate`].
    ///
    /// # Errors
    /// Any error of [`Self::validate`], and [`ManifestError::TooLarge`] above `max_bytes`, e.g.
    /// the 64 KiB a Flamingo host accepts.
    pub fn to_json(&self, max_bytes: usize) -> Result<Vec<u8>, ManifestError> {
        self.validate()?;
        let json =
            serde_json::to_vec_pretty(self).map_err(|_| ManifestError::Malformed("metadata"))?;
        if json.len() > max_bytes {
            return Err(ManifestError::TooLarge {
                size: json.len(),
                max_bytes,
            });
        }
        Ok(json)
    }

    fn release_key_mut(&mut self, kid: &str) -> Option<&mut ReleaseKey> {
        self.release_keys
            .iter_mut()
            .find(|k| k.jwk.prm.kid.as_deref() == Some(kid))
    }

    fn listed_manifests(&self) -> Result<Vec<ReleaseManifest>, ManifestError> {
        self.manifests
            .iter()
            .map(|jws| ReleaseManifest::from_jws(jws))
            .collect()
    }
}

impl Default for EngineProviderMetadata {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::SigningKey;

    use super::*;
    use crate::release_manifest::{MANIFEST_TYP, fixtures::*};

    #[test]
    fn reads_verified_manifests_from_metadata() {
        let active = sign(&payload());
        let other_key = SigningKey::from_bytes(&[0x22; 32].into()).unwrap();
        let unsigned = sign_raw(
            &header("ES256", MANIFEST_TYP),
            &serde_json::to_vec(&payload()).unwrap(),
            &other_key,
        );
        let mut foreign = payload();
        foreign.iss = "https://other.example".into();
        let foreign = sign(&foreign);
        let metadata = EngineProviderMetadata {
            version: 1,
            release_keys: vec![ReleaseKey {
                jwk: jwk(&signing_key(), KID),
                status: ReleaseStatus::Active,
            }],
            manifests: vec![active.clone(), unsigned, foreign, "not.a.jws".into()],
        };
        let json = serde_json::to_vec(&metadata).unwrap();
        let parsed = EngineProviderMetadata::parse(&json).unwrap();
        let manifests = parsed.verified_manifests(ISS);
        assert_eq!(manifests.len(), 1);
        assert_eq!(manifests[0].as_jws(), active);

        // Fetched for another issuer, only that issuer's manifests count.
        assert_eq!(parsed.verified_manifests("https://other.example").len(), 1);

        // A revoked key no longer vouches for its manifests.
        let mut revoked = parsed;
        revoked.release_keys[0].status = ReleaseStatus::Revoked;
        assert!(revoked.verified_manifests(ISS).is_empty());

        let mut wrong_version = metadata;
        wrong_version.version = 2;
        assert_eq!(
            EngineProviderMetadata::parse(&serde_json::to_vec(&wrong_version).unwrap()),
            Err(ManifestError::Invalid("metadata version"))
        );
    }

    #[test]
    fn adds_public_p256_release_keys_once() {
        let mut metadata = metadata();
        assert_eq!(
            metadata.add_release_key(jwk(&signing_key(), KID), ReleaseStatus::Retired),
            Err(ManifestError::Duplicate("release key kid"))
        );
        for kid in ["", "  "] {
            assert_eq!(
                metadata.add_release_key(jwk(&other_key(), kid), ReleaseStatus::Active),
                Err(ManifestError::Invalid("kid"))
            );
        }
        let mut no_kid = jwk(&other_key(), KID);
        no_kid.prm.kid = None;
        assert_eq!(
            metadata.add_release_key(no_kid, ReleaseStatus::Active),
            Err(ManifestError::Invalid("kid"))
        );
        let private = ReleaseKeyJwk {
            key: jose_jwk::Key::Ec(p256::SecretKey::from(other_key()).into()),
            prm: jwk(&other_key(), "private").prm,
        };
        assert_eq!(
            metadata.add_release_key(private, ReleaseStatus::Active),
            Err(ManifestError::PrivateKey)
        );
        let symmetric: ReleaseKeyJwk =
            serde_json::from_str(r#"{"kty":"oct","k":"AAAA","kid":"hmac"}"#).unwrap();
        assert_eq!(
            metadata.add_release_key(symmetric, ReleaseStatus::Active),
            Err(ManifestError::Malformed("release key"))
        );
        metadata
            .add_release_key(jwk(&other_key(), "release-2"), ReleaseStatus::Active)
            .unwrap();
        assert_eq!(metadata.release_keys.len(), 2);
    }

    #[test]
    fn retires_and_revokes_keys_but_never_unrevokes_them() {
        let mut metadata = metadata();
        metadata
            .set_key_status(KID, ReleaseStatus::Retired)
            .unwrap();
        assert!(metadata.active_key(KID).is_none());
        metadata.set_key_status(KID, ReleaseStatus::Active).unwrap();
        assert!(metadata.active_key(KID).is_some());
        metadata
            .set_key_status(KID, ReleaseStatus::Revoked)
            .unwrap();
        for status in [ReleaseStatus::Active, ReleaseStatus::Retired] {
            assert_eq!(
                metadata.set_key_status(KID, status),
                Err(ManifestError::RevokedKey)
            );
        }
        metadata
            .set_key_status(KID, ReleaseStatus::Revoked)
            .unwrap();
        assert_eq!(
            metadata.set_key_status("unknown", ReleaseStatus::Retired),
            Err(ManifestError::UnknownKey)
        );
    }

    #[test]
    fn adds_verified_manifests_of_the_issuer_with_rising_versions() {
        let mut metadata = metadata();
        let first = manifest(&payload());
        metadata.add_manifest(&first, ISS).unwrap();
        assert_eq!(
            metadata.add_manifest(&first, ISS),
            Err(ManifestError::Duplicate("manifest"))
        );
        let mut later = payload();
        later.version = 2;
        let later = manifest(&later);
        assert_eq!(
            metadata.add_manifest(&later, "https://other.example"),
            Err(ManifestError::IssuerMismatch)
        );
        metadata.add_manifest(&later, ISS).unwrap();

        let mut stale = payload();
        stale.version = 2;
        stale.errors.insert("0002".into(), "Another release".into());
        assert_eq!(
            metadata.add_manifest(&manifest(&stale), ISS),
            Err(ManifestError::StaleVersion)
        );
        assert_eq!(metadata.verified_manifests(ISS), vec![first, later]);
    }

    #[test]
    fn adds_only_manifests_signed_by_an_active_key() {
        let mut metadata = metadata();
        let unsigned = sign_raw(
            &header("ES256", MANIFEST_TYP),
            &serde_json::to_vec(&payload()).unwrap(),
            &other_key(),
        );
        assert_eq!(
            metadata.add_manifest(&ReleaseManifest::from_jws(&unsigned).unwrap(), ISS),
            Err(ManifestError::SignatureInvalid)
        );
        metadata
            .set_key_status(KID, ReleaseStatus::Retired)
            .unwrap();
        assert_eq!(
            metadata.add_manifest(&manifest(&payload()), ISS),
            Err(ManifestError::NoActiveKey)
        );
        assert!(metadata.manifests.is_empty());
    }

    #[test]
    fn adding_refuses_listed_manifests_of_another_issuer() {
        let mut foreign = payload();
        foreign.iss = "https://other.example".into();
        let mut metadata = metadata();
        metadata.manifests.push(sign(&foreign));
        let mut later = payload();
        later.version = 2;
        assert_eq!(
            metadata.add_manifest(&manifest(&later), ISS),
            Err(ManifestError::IssuerMismatch)
        );
    }

    #[test]
    fn removes_a_manifest_by_release_hash() {
        let mut metadata = metadata();
        let release = manifest(&payload());
        metadata.add_manifest(&release, ISS).unwrap();
        assert_eq!(
            metadata.remove_manifest(&[0; 32]),
            Err(ManifestError::NotListed)
        );
        metadata.remove_manifest(&release.release_hash()).unwrap();
        assert!(metadata.manifests.is_empty());
        assert_eq!(
            metadata.remove_manifest(&release.release_hash()),
            Err(ManifestError::NotListed)
        );
    }

    #[test]
    fn duplicate_kids_have_no_active_key() {
        let mut metadata = metadata();
        metadata.release_keys.push(ReleaseKey {
            jwk: jwk(&other_key(), KID),
            status: ReleaseStatus::Active,
        });
        assert!(metadata.active_key(KID).is_none());
        assert_eq!(
            metadata.add_manifest(&manifest(&payload()), ISS),
            Err(ManifestError::NoActiveKey)
        );
        assert_eq!(
            metadata.to_json(usize::MAX),
            Err(ManifestError::Duplicate("release key kid"))
        );
    }

    #[test]
    fn removes_every_copy_of_a_manifest() {
        let mut metadata = metadata();
        let release = sign(&payload());
        metadata.manifests = vec![release.clone(), release];
        assert_eq!(
            metadata.to_json(usize::MAX),
            Err(ManifestError::Duplicate("manifest"))
        );
        metadata
            .remove_manifest(&manifest(&payload()).release_hash())
            .unwrap();
        assert!(metadata.manifests.is_empty());
        assert!(metadata.to_json(usize::MAX).is_ok());
    }

    #[test]
    fn writes_only_metadata_a_provider_may_publish() {
        type Change = fn(&mut EngineProviderMetadata);
        let cases: [(Change, ManifestError); 7] = [
            (
                |m| m.version = 2,
                ManifestError::Invalid("metadata version"),
            ),
            (
                |m| m.release_keys[0].jwk.prm.kid = Some(" ".into()),
                ManifestError::Invalid("kid"),
            ),
            (
                |m| {
                    m.release_keys[0].jwk =
                        serde_json::from_str(r#"{"kty":"oct","k":"AAAA","kid":"release-1"}"#)
                            .unwrap();
                },
                ManifestError::Malformed("release key"),
            ),
            (
                |m| m.manifests.push("not.a.jws".into()),
                ManifestError::Malformed("release manifest"),
            ),
            (
                |m| {
                    let mut foreign = payload();
                    foreign.iss = "https://other.example".into();
                    m.manifests = vec![sign(&payload()), sign(&foreign)];
                },
                ManifestError::IssuerMismatch,
            ),
            (
                |m| {
                    m.manifests = vec![sign_raw(
                        &header("ES256", MANIFEST_TYP),
                        &serde_json::to_vec(&payload()).unwrap(),
                        &other_key(),
                    )];
                },
                ManifestError::SignatureInvalid,
            ),
            (
                |m| {
                    m.release_keys[0].jwk.prm.kid = Some("release-2".into());
                    m.manifests = vec![sign(&payload())];
                },
                ManifestError::UnknownKey,
            ),
        ];
        for (change, error) in cases {
            let mut metadata = metadata();
            change(&mut metadata);
            assert_eq!(metadata.to_json(usize::MAX), Err(error));
        }

        // A revoked key's manifests still verify, so revocations can be published.
        let mut revoked = metadata();
        revoked.add_manifest(&manifest(&payload()), ISS).unwrap();
        revoked.set_key_status(KID, ReleaseStatus::Revoked).unwrap();
        assert!(revoked.to_json(usize::MAX).is_ok());
    }

    #[test]
    fn writes_json_that_parses_back_within_the_budget() {
        let mut metadata = metadata();
        metadata.add_manifest(&manifest(&payload()), ISS).unwrap();
        let json = metadata.to_json(usize::MAX).unwrap();
        assert_eq!(EngineProviderMetadata::parse(&json), Ok(metadata.clone()));
        assert_eq!(metadata.to_json(json.len()), Ok(json.clone()));
        assert_eq!(
            metadata.to_json(json.len() - 1),
            Err(ManifestError::TooLarge {
                size: json.len(),
                max_bytes: json.len() - 1
            })
        );
        let empty = EngineProviderMetadata::new().to_json(usize::MAX).unwrap();
        assert_eq!(
            EngineProviderMetadata::parse(&empty),
            Ok(EngineProviderMetadata::default())
        );
    }

    fn manifest(payload: &crate::release_manifest::ManifestPayload) -> ReleaseManifest {
        ReleaseManifest::from_jws(&sign(payload)).unwrap()
    }

    fn other_key() -> SigningKey {
        SigningKey::from_bytes(&[0x22; 32].into()).unwrap()
    }
}
