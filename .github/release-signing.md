# Verify a signed release

Release signatures are published separately at
`ghcr.io/worldcoin/world-id-protocol/release-signatures:<release-tag>`.
The signing run records the bundle's immutable OCI digest. Prefer that digest
when recording a verified release.

The bundle includes a GitHub Sigstore attestation of the manifest and an
ML-DSA-65 signature over its SHA-512 checksum. The manifest identifies the
repository, release tag, source commit, and exact artifacts.

For crates, the manifest records the checksum of the published `.crate` from
crates.io. For circuit releases it records the four uploaded artifact checksums
and checks them against the tagged Git blobs. For tagged service images it
records the GHCR digest after verifying the existing build attestation.

## Verification

Obtain the trusted release key fingerprint from the release owner before
verifying. Set `TAG` to the signed release's tag. The fingerprint is the SHA-256 digest of the DER-encoded SubjectPublicKeyInfo.
A copy of the public key in the bundle lets you verify historical signatures
after key rotation. Verify its fingerprint against the pin for that release.

```sh
oras pull "ghcr.io/worldcoin/world-id-protocol/release-signatures:$TAG"
sha256sum release-mldsa65.der
```

With a matching fingerprint, verify the signature with OpenSSL 3.5 or newer,
then verify the manifest checksum and GitHub attestation.

```sh
openssl pkeyutl -verify -rawin -pubin -keyform DER \
  -inkey release-mldsa65.der \
  -in release-checksums.sha512 \
  -sigfile release-checksums.sha512.mldsa65.sig
sha512sum --check release-checksums.sha512
gh attestation verify release-manifest.json \
  --repo worldcoin/world-id-protocol \
  --signer-workflow worldcoin/world-id-protocol/.github/workflows/sign-release.yml \
  --source-ref refs/heads/main \
  --bundle release-manifest.sigstore.json
```

Check that the manifest names the repository and release you intended to use.
Compare each downloaded artifact's SHA-256 with its manifest entry, or pull a
container by the manifest's exact OCI digest.

## Release operator steps

1. Set `RELEASE_PQC_ROLE_ARN`, `RELEASE_PQC_KEY_ARN` and
   `RELEASE_PQC_PUBLIC_KEY_SHA256` in the protected `release-signing` environment.
   Use the dedicated key's immutable ARN and independently distribute the
   corresponding public-key fingerprint.
2. Set the repository variable `RELEASE_PQC_AUTO_START` to `true` once the
   signing key and approved environment are ready. Crate, circuit, and tagged service releases queue signing after their existing publication steps.
3. Review the resolved commit, artifact digests, and manifest SHA-256 in the
   **Sign release** run summary. An independent reviewer approves the prepared
   manifest. The signer verifies the approval and manifest, signs and attests
   it, and reads back the uploaded bundle by digest.
4. On the first run, make the new signature package public in GHCR and verify
   anonymous retrieval. Record the bundle digest in the release handoff.

To recover signing, dispatch a new **Sign release** run from `main` with the
published tag. For an automatically queued run, include its original
`source_run` input. Signing requires a fresh run so the reviewer approves its
prepared manifest. A new run can move the bundle's discovery tag to a new digest.

To stop signing, disable the signing role's KMS access. Retain the old public
keys and fingerprints so consumers can verify earlier releases.
