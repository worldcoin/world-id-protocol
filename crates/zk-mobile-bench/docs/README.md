# zk-mobile-bench

Mobile benchmarks for World ID ZK proof generation using [mobench](https://github.com/worldcoin/mobile-bench-rs).

## Quick Start

Install mobench:

```bash
cargo install mobench --version 0.2.0 --locked
```

Build and run locally:

```bash
cargo-mobench build --target ios --release --crate-path crates/zk-mobile-bench
cargo-mobench package-ipa --method adhoc --crate-path crates/zk-mobile-bench
cargo-mobench package-xcuitest --crate-path crates/zk-mobile-bench
```

Run a benchmark on BrowserStack:

```bash
cargo-mobench run \
  --target ios \
  --function zk_mobile_bench::bench_nullifier_proving_only \
  --iterations 30 \
  --warmup 5 \
  --devices "iPhone 11-13" \
  --crate-path crates/zk-mobile-bench \
  --release \
  --fetch
```

BrowserStack runs remain the right path for timing and memory benchmarks.
BrowserStack native profiling is unsupported in `mobench` `0.2.0`; use the
local provider for native capture.

Capture a local native profile:

```bash
cargo mobench profile run \
  --target ios \
  --provider local \
  --backend ios-instruments \
  --crate-path crates/zk-mobile-bench \
  --function zk_mobile_bench::bench_nullifier_proving_only
```

Render a local markdown summary with per-function device comparison plots:

```bash
cargo mobench report summarize \
  --summary target/mobench/ci/ios/summary.json \
  --plots auto
```

`summary.md` uses per-sample `cpu_time_ms` plus `cpu_total_ms`, `cpu_median_ms`,
`peak_memory_kb`, `peak_memory_growth_kb`, and `process_peak_memory_kb` for
canonical resource fields.
CI summaries and PR comments can include inline `plots/*.svg` when plot rendering succeeds.
Benchmark reports also preserve optional semantic `phases` emitted by
`mobench_sdk::timing::profile_phase(...)` and harness `timeline` spans.

## CI Triggers

- **PR comment**: `/mobench platform=both iterations=30 warmup=5`
- **PR label**: Add the `bench` label (dispatches after compile gate passes)
- **Manual**: Actions > "Mobile Benchmarks" > Run workflow
- **Publish results**: same manual workflow on `main`, set **open_results_pr=true** and **device_profile=all** (leave `pr_number` empty)

## Results

Checked-in BrowserStack results live in
[`../results/`](../results/) ([`LATEST.md`](../results/LATEST.md)).

- **Refresh**: Actions → Mobile Benchmarks on `main` with `open_results_pr=true` and `device_profile=all` (and empty `pr_number`). On success the workflow opens a PR that updates these files; merge it to adopt the new snapshot.
- **Devices**: profiles are tags in [`../device-matrix.yaml`](../device-matrix.yaml); `all` covers the low/mid/high tiers, so summaries and plots compare devices side by side.
- **PR runs** (`/mobench`, `bench` label) post sticky comments with their own results; they do not modify the checked-in snapshot.

## Benchmark Functions

| Function | Proof | What it measures |
|---|---|---|
| `bench_query_proof_generation` | π1 query | Full measured path: fixture/input generation, witness generation, and Groth16 proving |
| `bench_query_cached_proof_generation` | π1 query | `generate_proof` with cached input/material; includes witness generation and Groth16 proving, but excludes fixture setup |
| `bench_query_witness_generation_only` | π1 query | Circom witness generation only, with cached input/material |
| `bench_query_proving_only` | π1 query | Groth16 proving only, from a cached witness |
| `bench_nullifier_proof_generation` | π2 nullifier | Full measured path: fixture/input generation, witness generation, and Groth16 proving |
| `bench_nullifier_witness_generation_only` | π2 nullifier | Circom witness generation only, with cached input/material |
| `bench_nullifier_proving_only` | π2 nullifier | Groth16 proving only, from a cached witness |
| `bench_ownership_proof_generation` | WIP-103 ownership | Full path: prover deserialization, ACIR witness solving, and WHIR proving; stage times reported via the `prover_load`, `witness`, and `prove` phases |
| `bench_embedding_similarity_proof_generation` | WIP-202 embedding similarity | Full path: prover deserialization, ACIR witness solving, and WHIR proving; stage times reported via the `prover_load`, `witness`, and `prove` phases |
| `bench_noir_oprf_query_proof_generation` | π1 query on Noir/ProveKit | Full path: prover deserialization, input checks and ACIR witness solving, and WHIR proving; stage times reported via the `prover_load`, `witness`, and `prove` phases |
| `bench_v2_query_proofs_generation` | π1 query, both proofs | The two proofs a V2 OPRF request carries, ProveKit then Groth16 from one input; stage times reported via the `provekit_prover_load`, `provekit_witness`, `provekit_prove`, `groth16_load`, `groth16_witness`, and `groth16_prove` phases |

CI runs all eleven functions by default. The function list is specified directly
in the caller workflow (`mobile-bench.yml`) via the `functions` input to the
reusable workflow.
