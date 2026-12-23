# World ID Proof

World ID is an anonymous proof of human for the age of AI.

This crate provides the functionality for World ID Proofs.

More information can be found in the [World ID Developer Documentation](https://docs.world.org/world-id).

## Artifact provenance

Each ZK artifact type has exactly one way of being obtained:

- **Circom artifacts** (zkeys, witness graphs) are trusted-setup outputs and cannot be
  rebuilt. `build.rs` uses files committed in this repository when present (development),
  and otherwise downloads them from the GitHub release tag pinned in `build.rs`.
  Material loaders verify them against SHA-256 fingerprints pinned in `src/oprf_query.rs`
  (query proof) and `src/nullifier_proof.rs` (nullifier proof).
- **Noir proof artifacts** (`ownership_proof.pkp` / `.pkv`, `embedding_similarity.pkp` / `.pkv`,
  `oprf_query_proof.pkp` / `.pkv`, `oprf_nullifier_proof.pkp` / `.pkv`) are always built
  ad-hoc by `build.rs` from the checked-in circuit source using `nargo`. The required
  `nargo` version is pinned (see `flake.nix` and `REQUIRED_NARGO_VERSION` in `build.rs`); the build
  fails if a different version is on PATH, since a version mismatch can produce keys
  incompatible with everyone else's.

### Features

By default **nothing is embedded**: ZK artifacts are provided at runtime through a
`ZkArtifactSource` (embedded, filesystem, or a client-provided implementation).
Embedding artifacts into the binary is an explicit opt-in per artifact:

##### `embed-zkeys`

build.rs will include the Circom zkey files (query + nullifier proof material) into the
binary (committed files when building in-repo, otherwise downloaded from the pinned GitHub
release).

Download from github is done as a workaround to circumvent the max crates.io hosting limit.

##### `compress-zkeys` (implies `embed-zkeys`)

build.rs will additionally compress the zkey files before embedding them.
At runtime, zkeys are decompressed in memory during initialization.

##### `embed-ownership-prover` / `embed-ownership-verifier`

build.rs will build the Noir ownership proof artifacts with `nargo` and embed the selected
one(s) into the binary. The prover is multi-MB; verifying-only consumers should enable just
the verifier. Requires `nargo` on PATH at the pinned version — use `nix develop` or:

```sh
noirup --version v1.0.0
```

##### `embed-embedding-similarity-prover` / `embed-embedding-similarity-verifier`

UNAUDITED. build.rs builds the WIP-202 Proof of Embedding Similarity artifacts the same way, in
the same build script, and `EmbeddedZkArtifacts` serves them through
`ZkArtifactSource::{embedding_similarity_prover, embedding_similarity_verifier}`.
Not part of `embed-noir-artifacts`.

##### `embed-oprf-query-prover` / `embed-oprf-query-verifier` / `embed-oprf-nullifier-prover` / `embed-oprf-nullifier-verifier`

UNAUDITED. build.rs builds the Noir OPRF Query Proof and OPRF Nullifier Proof artifacts the same
way, and `EmbeddedZkArtifacts` serves them through
`ZkArtifactSource::{oprf_query_prover, oprf_query_verifier, oprf_nullifier_prover, oprf_nullifier_verifier}`.
Not part of `embed-noir-artifacts`.

##### Umbrellas

- `embed-noir-artifacts` = ownership prover + verifier
- `embed-zk-artifacts` = everything

## Circom circuit artifacts

The release tag is intentionally separate from the crate/software version track, e.g.
`circuit-artifacts-v0.1.0`. Artifacts published under that tag:

- `circom/OPRFQueryGraph.bin`
- `circom/OPRFNullifierGraph.bin`
- `circom/OPRFQuery.arks.zkey`
- `circom/OPRFNullifier.arks.zkey`

Material loaders verify artifacts against the SHA-256 fingerprints pinned in
`src/oprf_query.rs` and `src/nullifier_proof.rs`.

### Publishing circuit artifact releases

Releases are created manually via the `Release circuit artifacts` GitHub Actions workflow,
with a tag like `circuit-artifacts-v0.1.0`. The workflow creates a GitHub release and
attaches the Circom artifact files listed above (committed in this repository). When
publishing a new tag, update both the pinned tag in `build.rs` and the pinned SHA-256
fingerprints in `src/oprf_query.rs` and `src/nullifier_proof.rs`.

## Noir ownership proof

The Noir ownership proof APIs are available on native targets. They can either use explicit
prover/verifier material loaded from readers or paths, or embedded artifacts when the
corresponding `embed-ownership-prover` / `embed-ownership-verifier` feature is enabled.

### ProveKit 1.2.1 migration

[ProveKit 1.2.0](https://github.com/worldfnd/provekit/releases/tag/v1.2.0) moves the witness
commitment to ZO0K and Noir to 1.0.0, and fixes constant binding, public-input binding and
masking. It rejects the 1.0.x prover keys (`.pkp`), verifier keys (`.pkv`) and proofs, so every
Noir circuit's key pair must be regenerated with the pinned ProveKit 1.2.1 compiler and
`nargo` 1.0.0. The Noir source is unchanged.

Clear previous package build outputs first to avoid selecting stale keys left by older builds
with a different feature set. Then build with both ownership embed features to regenerate the
pair from the checked-in source:

```sh
cargo clean -p world-id-proof
cargo build --locked -p world-id-proof --features embed-noir-artifacts
cargo test --locked -p world-id-proof --features embed-noir-artifacts ownership_proof
```

The generated files are in `target/debug/build/world-id-proof-*/out/` (or the corresponding
release directory when using `--release`); they are build outputs, not checked-in artifacts.
Embedded consumers receive the regenerated keys when rebuilt. Consumers loading artifacts
from files or a custom `ZkArtifactSource` must replace both keys and generate new proofs with
the new prover. Deploy the matching verifier key with those proofs: v1.0.3 keys are
rejected by v1.2.1, and old proofs cannot be reused with the new keys. Keep the previous
version's keys and proofs available for the coordinated rollout.

### oprf-nr v3.0.0 migration

The Noir circuits use TACEO `oprf-nr` v3.0.0 and `eddsa_poseidon2` v0.9.0, which change the
constraints of every circuit that verifies EdDSA or computes an OPRF. The keys of the ownership,
embedding similarity, OPRF Query and OPRF Nullifier circuits change. Regenerate them as above,
and deploy each new verifier key together with proofs from the new prover: old proofs do not
verify with the new keys. The ownership circuit was audited on `oprf-nr` v2.0.0; v3.0.0 is
unaudited.

## Noir embedding similarity proof (WIP-202)

`embedding_similarity_proof` proves and verifies the WIP-202 circuit the same way. Callers build
an `EmbeddingSimilarityCircuitInput` from a verified Flamingo Token, the World ID's account and
its PoH Credential. `check_embedding_similarity_input_validity` runs before proving and reports
the first input that would fail the circuit. Verification takes the RP's
`EmbeddingSimilarityRequestInputs`, built with `from_request`; the proof carries the public inputs
the prover chose.

## Noir OPRF Query and OPRF Nullifier Proofs

UNAUDITED. `noir_oprf_query_proof` and `noir_oprf_nullifier_proof` prove and verify the Noir ports
of the circom OPRF Query and OPRF Nullifier circuits the same way. They take the circom inputs;
the nullifier proof also takes the Credential's raw claims (`NoirNullifierProofCircuitInput`). Each
input check runs the circom one plus the bounds only the Noir circuit enforces, and proving fails if
the proof's output differs from the checked `q` or nullifier.
