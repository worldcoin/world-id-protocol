//! The release flow of the README, end to end, with a local key in place of AWS KMS.
#![allow(
    unused_crate_dependencies,
    reason = "the binary's dependencies are passed to its tests too"
)]

use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use p256::ecdsa::{Signature, SigningKey, signature::hazmat::PrehashSigner as _};
use sha2::{Digest as _, Sha384};

const ISS: &str = "https://engines.example.com";
const WORKER: &[u8] = b"engine executable";
/// The DER prefix of a P-256 `SubjectPublicKeyInfo`, before the uncompressed point.
const P256_SPKI_PREFIX: &str = "3059301306072a8648ce3d020106082a8648ce3d030107034200";

const PREPARE: &str =
    "manifest prepare --payload payload.json --kid release-1 --worker engine --out-dir .";
const ASSEMBLE: &str = "manifest assemble --signing-input signing_input.txt --signature sig.der \
                        --metadata metadata.json --out manifest.jws";

#[test]
fn lists_verifies_and_withdraws_an_assembled_release() {
    let dir = signed_release("release_flow");
    let add = format!("metadata add --metadata metadata.json --manifest manifest.jws --iss {ISS}");
    succeed(&dir, &add);
    assert_eq!(
        fail(&dir, &add),
        "error: updating metadata.json: duplicate manifest"
    );
    assert_eq!(
        fail(
            &dir,
            "metadata add --metadata metadata.json --manifest manifest.jws --iss https://other.example"
        ),
        "error: updating metadata.json: manifest iss is not the expected issuer"
    );

    let verify =
        format!("manifest verify --manifest manifest.jws --iss {ISS} --metadata metadata.json");
    let release_hash = succeed(&dir, &verify);
    assert_eq!(release_hash.len(), 64);

    succeed(
        &dir,
        &format!("metadata remove --metadata metadata.json --release-hash {release_hash}"),
    );
    assert_eq!(
        fail(&dir, &verify),
        "error: manifest.jws is not listed in the metadata, so its release is withdrawn or not \
         yet published"
    );
}

#[test]
fn prints_engine_config_hashes_of_listed_pipelines_only() {
    let dir = signed_release("engine_config_hash");
    let hash = succeed(
        &dir,
        "engine-config-hash --manifest manifest.jws --pipeline 1",
    );
    assert!(hash.starts_with("0x") && hash.len() == 66, "{hash}");
    assert_eq!(
        fail(
            &dir,
            "engine-config-hash --manifest manifest.jws --pipeline 2"
        ),
        "error: manifest.jws has no pipeline 2"
    );
}

#[test]
fn assembles_only_under_an_active_key() {
    let dir = signed_release("retired_key");
    succeed(
        &dir,
        "metadata key status --metadata metadata.json --kid release-1 --status retired",
    );
    assert_eq!(
        fail(&dir, ASSEMBLE),
        "error: assembling the manifest: no active release key has the manifest's kid"
    );
    succeed(
        &dir,
        "metadata key status --metadata metadata.json --kid release-1 --status revoked",
    );
    assert_eq!(
        fail(
            &dir,
            "metadata key status --metadata metadata.json --kid release-1 --status active"
        ),
        "error: updating metadata.json: a revoked release key stays revoked"
    );
}

#[test]
fn assembles_raw_signatures_and_lists_only_rising_versions() {
    let dir = signed_release("raw_signature");
    let digest = fs::read(dir.join("digest.bin")).unwrap();
    let signature: Signature = signing_key().sign_prehash(&digest).unwrap();
    fs::write(dir.join("sig.der"), signature.to_bytes()).unwrap();
    succeed(&dir, ASSEMBLE);
    let add = format!("metadata add --metadata metadata.json --manifest manifest.jws --iss {ISS}");
    succeed(&dir, &add);

    let mut stale: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("payload.json")).unwrap()).unwrap();
    stale["errors"]["0002"] = "Another release".into();
    fs::write(dir.join("payload.json"), stale.to_string()).unwrap();
    succeed(&dir, PREPARE);
    let digest = fs::read(dir.join("digest.bin")).unwrap();
    let signature: Signature = signing_key().sign_prehash(&digest).unwrap();
    fs::write(dir.join("sig.der"), signature.to_der().as_bytes()).unwrap();
    succeed(&dir, ASSEMBLE);
    assert_eq!(
        fail(&dir, &add),
        "error: updating metadata.json: manifest version must be greater than every listed version"
    );
}

#[test]
fn verify_refuses_a_manifest_of_another_issuer_before_fetching() {
    let dir = signed_release("verify_iss");
    assert_eq!(
        fail(
            &dir,
            "manifest verify --manifest manifest.jws --iss https://other.example"
        ),
        format!("error: manifest.jws is of iss {ISS:?}, not \"https://other.example\"")
    );
}

#[test]
fn reactivates_a_retired_key() {
    let dir = signed_release("reactivate_key");
    for status in ["retired", "active"] {
        succeed(
            &dir,
            &format!(
                "metadata key status --metadata metadata.json --kid release-1 --status {status}"
            ),
        );
    }
    succeed(&dir, ASSEMBLE);
    assert_eq!(
        fail(
            &dir,
            "metadata key status --metadata metadata.json --kid release-2 --status retired"
        ),
        "error: updating metadata.json: no release key has that kid"
    );
}

#[test]
fn refuses_release_hashes_that_are_not_64_hex_digits() {
    let dir = signed_release("bad_release_hash");
    let before = fs::read(dir.join("metadata.json")).unwrap();
    for hash in ["00", &"g".repeat(64), &"0".repeat(66)] {
        let output = run(
            &dir,
            &format!("metadata remove --metadata metadata.json --release-hash {hash}"),
        );
        assert!(!output.status.success(), "{hash}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains("expected 64 hex digits"), "{stderr}");
    }
    assert_eq!(fs::read(dir.join("metadata.json")).unwrap(), before);
}

#[test]
fn prepare_creates_the_output_directory() {
    let dir = fresh_dir("prepare_out_dir");
    fs::write(dir.join("engine"), WORKER).unwrap();
    fs::write(dir.join("payload.json"), payload(&Sha384::digest(WORKER))).unwrap();
    succeed(
        &dir,
        "manifest prepare --payload payload.json --kid release-1 --worker engine --out-dir out/new",
    );
    assert_eq!(fs::read(dir.join("out/new/digest.bin")).unwrap().len(), 32);
}

#[test]
fn refuses_a_worker_that_does_not_match_the_engine_hash() {
    let dir = fresh_dir("worker_mismatch");
    fs::write(dir.join("payload.json"), payload(&Sha384::digest(WORKER))).unwrap();
    fs::write(dir.join("engine"), b"another executable").unwrap();
    let error = fail(&dir, PREPARE);
    assert!(error.contains("is not the SHA-384"), "{error}");
    assert!(!dir.join("digest.bin").exists());
}

#[test]
fn leaves_the_metadata_unchanged_above_the_size_limit() {
    let dir = fresh_dir("size_limit");
    fs::write(dir.join("key.der"), spki(&signing_key())).unwrap();
    succeed(&dir, "metadata init --metadata metadata.json");
    assert!(fail(&dir, "metadata init --metadata metadata.json").starts_with("error: creating"));
    let before = fs::read(dir.join("metadata.json")).unwrap();
    let error = fail(
        &dir,
        "metadata key add --metadata metadata.json --spki key.der --kid release-1 --max-bytes 64",
    );
    assert!(error.ends_with("above the limit of 64"), "{error}");
    assert_eq!(fs::read(dir.join("metadata.json")).unwrap(), before);
}

#[test]
fn refuses_an_issuer_rps_cannot_fetch_before_signing() {
    let dir = fresh_dir("unfetchable_iss");
    fs::write(dir.join("engine"), WORKER).unwrap();
    let mut payload: serde_json::Value =
        serde_json::from_str(&payload(&Sha384::digest(WORKER))).unwrap();
    payload["iss"] = "https://engines.example.com:abc".into();
    fs::write(dir.join("payload.json"), payload.to_string()).unwrap();
    let error = fail(&dir, PREPARE);
    assert!(error.contains("invalid iss"), "{error}");
    assert!(!dir.join("digest.bin").exists());
}

#[cfg(unix)]
#[test]
fn keeps_the_metadata_permissions_on_edits() {
    use std::os::unix::fs::PermissionsExt as _;

    let dir = fresh_dir("metadata_permissions");
    fs::write(dir.join("key.der"), spki(&signing_key())).unwrap();
    succeed(&dir, "metadata init --metadata metadata.json");
    let path = dir.join("metadata.json");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    succeed(
        &dir,
        "metadata key add --metadata metadata.json --spki key.der --kid release-1",
    );
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o644
    );
}

/// A directory in which a release was prepared, signed as `aws kms sign --message-type DIGEST`
/// does, and assembled into `manifest.jws` under `metadata.json`'s key `release-1`.
fn signed_release(name: &str) -> PathBuf {
    let dir = fresh_dir(name);
    fs::write(dir.join("key.der"), spki(&signing_key())).unwrap();
    fs::write(dir.join("engine"), WORKER).unwrap();
    fs::write(dir.join("payload.json"), payload(&Sha384::digest(WORKER))).unwrap();
    succeed(&dir, "metadata init --metadata metadata.json");
    succeed(
        &dir,
        "metadata key add --metadata metadata.json --spki key.der --kid release-1",
    );
    succeed(&dir, PREPARE);
    let digest = fs::read(dir.join("digest.bin")).unwrap();
    let signature: Signature = signing_key().sign_prehash(&digest).unwrap();
    fs::write(dir.join("sig.der"), signature.to_der().as_bytes()).unwrap();
    succeed(&dir, ASSEMBLE);
    dir
}

/// The trimmed stdout of a command that succeeds in `dir`.
fn succeed(dir: &Path, command: &str) -> String {
    let output = run(dir, command);
    assert!(
        output.status.success(),
        "{command}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .unwrap()
        .trim_end()
        .to_owned()
}

/// The single line of stderr of a command that fails in `dir`.
fn fail(dir: &Path, command: &str) -> String {
    let output = run(dir, command);
    assert!(!output.status.success(), "{command} succeeded");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    stderr.trim_end().to_owned()
}

fn run(dir: &Path, command: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_world-id-flamingo"))
        .args(command.split_whitespace())
        .current_dir(dir)
        .output()
        .unwrap()
}

fn fresh_dir(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x11; 32].into()).unwrap()
}

fn spki(key: &SigningKey) -> Vec<u8> {
    let point = key.verifying_key().to_encoded_point(false);
    [
        hex::decode(P256_SPKI_PREFIX).unwrap(),
        point.as_bytes().to_vec(),
    ]
    .concat()
}

/// Pipeline 1 of WIP-201 Appendix A2 for an Engine with `engine_hash`.
fn payload(engine_hash: &[u8]) -> String {
    serde_json::json!({
        "iss": ISS,
        "engine_hash": hex::encode(engine_hash),
        "version": 1_764_000_000,
        "pipelines": [{
            "pipeline_id": 1,
            "type": "EXAMPLE<2>(reference#hvar,live#sha256,evidence*)",
            "strictness_levels": [1, 2],
            "inputs": [
                {"role": "reference", "label": "stored_image", "media_types": ["image/jpeg"]},
                {"role": "live", "label": "front_frame", "media_types": ["image/jpeg"]},
            ],
            "response_slots": [500, 16000],
        }],
        "errors": {"0001": "No face found"},
    })
    .to_string()
}
