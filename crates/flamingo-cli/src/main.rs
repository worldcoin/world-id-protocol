#![doc = include_str!("../README.md")]

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand, ValueEnum};
use world_id_flamingo::ReleaseStatus;

mod fetch;
mod files;
mod manifest;
mod metadata;

/// The Flamingo host's limit on the metadata file, in bytes.
const DEFAULT_MAX_METADATA_BYTES: usize = 65_536;

/// Prepares, assembles and checks WIP-201 Engine release manifests and maintains Engine Provider
/// metadata. Signing happens outside this tool, e.g. with `aws kms sign`.
#[derive(Parser)]
#[command(name = "world-id-flamingo", version)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Release manifests.
    #[command(subcommand)]
    Manifest(ManifestCommand),
    /// The Engine Provider metadata file.
    #[command(subcommand)]
    Metadata(MetadataCommand),
    /// Prints the `engine_config_hash` RPs allowlist for a pipeline of a manifest. It does not
    /// verify the manifest; run `manifest verify` first.
    EngineConfigHash {
        /// The release manifest, a compact JWS.
        #[arg(long)]
        manifest: PathBuf,
        /// The pipeline's `pipeline_id`.
        #[arg(long)]
        pipeline: u16,
    },
}

#[derive(Subcommand)]
enum ManifestCommand {
    /// Checks a manifest payload against the worker executable and writes `signing_input.txt` and
    /// `digest.bin`, its SHA-256, which the release key signs.
    Prepare {
        /// The manifest payload JSON.
        #[arg(long)]
        payload: PathBuf,
        /// The `kid` of the release key that will sign.
        #[arg(long)]
        kid: String,
        /// The Engine executable, whose SHA-384 must be the payload's `engine_hash`.
        #[arg(long)]
        worker: PathBuf,
        /// Where to write the two files; created if missing.
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Builds `manifest.jws` from a signing input and its ES256 signature, DER or raw `r || s`,
    /// and verifies it under the metadata's active key for its `kid`.
    Assemble {
        /// The `signing_input.txt` from `manifest prepare`.
        #[arg(long)]
        signing_input: PathBuf,
        /// The signature over `digest.bin`.
        #[arg(long)]
        signature: PathBuf,
        /// The current Engine Provider metadata.
        #[arg(long)]
        metadata: PathBuf,
        /// Where to write the manifest.
        #[arg(long, default_value = "manifest.jws")]
        out: PathBuf,
    },
    /// Runs an RP's check of a manifest: of `--iss`, listed in its metadata and signed by an
    /// active release key. Prints its `release_hash`.
    Verify {
        /// The release manifest, a compact JWS.
        #[arg(long)]
        manifest: PathBuf,
        /// The Engine Provider the manifest must be of.
        #[arg(long)]
        iss: String,
        /// A local metadata file; by default it is fetched from `<iss>/.well-known/world-id-engine.json`.
        #[arg(long)]
        metadata: Option<PathBuf>,
        /// Largest metadata file to fetch, in bytes.
        #[arg(long, default_value_t = DEFAULT_MAX_METADATA_BYTES)]
        max_bytes: usize,
    },
}

#[derive(Subcommand)]
enum MetadataCommand {
    /// Writes new metadata without keys or manifests; refuses to overwrite a file.
    Init {
        /// The metadata file to create.
        #[arg(long)]
        metadata: PathBuf,
    },
    /// Lists a new release manifest, signed by an active key, with a version above every listed one.
    Add {
        #[command(flatten)]
        target: MetadataTarget,
        /// The release manifest, a compact JWS.
        #[arg(long)]
        manifest: PathBuf,
        /// The Engine Provider the manifest must be of.
        #[arg(long)]
        iss: String,
    },
    /// Removes the manifest with a `release_hash`, which withdraws its release.
    Remove {
        #[command(flatten)]
        target: MetadataTarget,
        /// The release's `release_hash`, 64 hex digits, as `manifest verify` prints it.
        #[arg(long, value_parser = parse_release_hash)]
        release_hash: [u8; 32],
    },
    /// Release keys.
    #[command(subcommand)]
    Key(KeyCommand),
}

#[derive(Subcommand)]
enum KeyCommand {
    /// Adds a P-256 release key from its `SubjectPublicKeyInfo` DER, as `aws kms get-public-key`
    /// returns it. A key is added before the first release it signs.
    Add {
        #[command(flatten)]
        target: MetadataTarget,
        /// The public key as `SubjectPublicKeyInfo` DER.
        #[arg(long)]
        spki: PathBuf,
        /// The key's `kid`.
        #[arg(long)]
        kid: String,
        /// The key's initial status.
        #[arg(long, value_enum, default_value_t = KeyStatus::Active)]
        status: KeyStatus,
    },
    /// Sets a release key's status, e.g. to retire or revoke it. A revoked key stays revoked.
    Status {
        #[command(flatten)]
        target: MetadataTarget,
        /// The key's `kid`.
        #[arg(long)]
        kid: String,
        /// The new status.
        #[arg(long, value_enum)]
        status: KeyStatus,
    },
}

/// A metadata file that a command edits in place.
#[derive(clap::Args)]
struct MetadataTarget {
    /// The metadata file, rewritten in place.
    #[arg(long)]
    metadata: PathBuf,
    /// Largest metadata file to write, in bytes.
    #[arg(long, default_value_t = DEFAULT_MAX_METADATA_BYTES)]
    max_bytes: usize,
}

/// A release key status, as the metadata file spells it.
#[derive(Clone, Copy, ValueEnum)]
enum KeyStatus {
    Active,
    Retired,
    Revoked,
}

impl From<KeyStatus> for ReleaseStatus {
    fn from(status: KeyStatus) -> Self {
        match status {
            KeyStatus::Active => Self::Active,
            KeyStatus::Retired => Self::Retired,
            KeyStatus::Revoked => Self::Revoked,
        }
    }
}

fn main() -> ExitCode {
    // The workspace enables more than one rustls provider, so the HTTPS client needs one chosen.
    let _ = rustls::crypto::ring::default_provider().install_default();
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> eyre::Result<()> {
    match command {
        Command::Manifest(ManifestCommand::Prepare {
            payload,
            kid,
            worker,
            out_dir,
        }) => manifest::prepare(&payload, &kid, &worker, &out_dir),
        Command::Manifest(ManifestCommand::Assemble {
            signing_input,
            signature,
            metadata,
            out,
        }) => manifest::assemble(&signing_input, &signature, &metadata, &out),
        Command::Manifest(ManifestCommand::Verify {
            manifest,
            iss,
            metadata,
            max_bytes,
        }) => {
            let release_hash = manifest::verify(&manifest, &iss, metadata.as_deref(), max_bytes)?;
            println!("{}", hex::encode(release_hash));
            Ok(())
        }
        Command::EngineConfigHash { manifest, pipeline } => {
            println!("{}", manifest::engine_config_hash(&manifest, pipeline)?);
            Ok(())
        }
        Command::Metadata(command) => run_metadata(command),
    }
}

fn run_metadata(command: MetadataCommand) -> eyre::Result<()> {
    match command {
        MetadataCommand::Init { metadata } => metadata::init(&metadata),
        MetadataCommand::Add {
            target,
            manifest,
            iss,
        } => metadata::edit(&target.metadata, target.max_bytes, |m| {
            metadata::add_manifest(m, &manifest, &iss)
        }),
        MetadataCommand::Remove {
            target,
            release_hash,
        } => metadata::edit(&target.metadata, target.max_bytes, |m| {
            Ok(m.remove_manifest(&release_hash)?)
        }),
        MetadataCommand::Key(KeyCommand::Add {
            target,
            spki,
            kid,
            status,
        }) => metadata::edit(&target.metadata, target.max_bytes, |m| {
            metadata::add_release_key(m, &spki, &kid, status.into())
        }),
        MetadataCommand::Key(KeyCommand::Status {
            target,
            kid,
            status,
        }) => metadata::edit(&target.metadata, target.max_bytes, |m| {
            Ok(m.set_key_status(&kid, status.into())?)
        }),
    }
}

fn parse_release_hash(hex: &str) -> Result<[u8; 32], String> {
    let mut hash = [0; 32];
    hex::decode_to_slice(hex, &mut hash).map_err(|_| "expected 64 hex digits".to_owned())?;
    Ok(hash)
}
