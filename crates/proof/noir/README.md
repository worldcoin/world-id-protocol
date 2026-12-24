# Noir circuits

## Packages

- `world-id-components/` — Library of the WIP-100 Circuit Components (World ID Authentication, Credential Verification, Session Commitment, OPRF Query, OPRF Nullifier), the variable-length hash `H_var`, and `utils::pin`, which pins otherwise unused public inputs in the circuit; shared by the circuits. The `oprf` module builds on TACEO `oprf-nr` v3.0.0 (unaudited), the successor of the [Least Authority audited](https://github.com/TaceoLabs/oprf-nr/tree/v1.0.0/audits) `oprf-service` circuits.
- `flamingo-token/` — Library verifying a WIP-201 Flamingo Token inside a circuit that keeps it private (WIP-201 §4.8, checks 2 and 3). **🚧 Unaudited, in active development.**
- `ownership-proof/` — Proof of Ownership (WIP-103). [Audited](../../../audits/2026-10-02-circuits-least-authority-wip-103.pdf) on `eddsa_poseidon2` v0.8.0 (`oprf-nr` v2.0.0); its EdDSA now runs on the unaudited `oprf-nr` v3.0.0.
- `oprf-query-proof/` — OPRF Query Proof, the Noir port of `circom/main/OPRFQueryProof.circom` on the WIP-100 components. Same public inputs in the same order, minus `depth`, which WIP-100 fixes at 30; `leaf_index` must be nonzero, and the output `q` follows the inputs, where circom puts it first. **🚧 Unaudited.**
- `oprf-nullifier-proof/` — OPRF Nullifier Proof, the Noir port of `circom/main/OPRFNullifierProof.circom` on the WIP-100 components. Same public inputs in the same order, minus `depth`; `leaf_index` must be nonzero, `oprf_pk` in the prime-order subgroup, `current_timestamp` below 2^32 and `cred_genesis_issued_at_min` below 2^64, and the output `nullifier` follows the inputs, where circom puts it first. **🚧 Unaudited.**
- `embedding-similarity/` — WIP-202 Proof of Embedding Similarity over a WIP-201 Flamingo Token. **🚧 Unaudited, in active development.**
- `authenticator-assertion/` — WIP-106 Trust Anchor Key Token (`BabyJubJub-EdDSA-Poseidon2`) and Authenticator Assertion Token (`ES256`) verification. **🚧 Warning. This is WIP and in active development, things may change significantly.**

## Consuming `authenticator-assertion`

A circuit calling `verify_assertion` MUST:

- expose every field of `AuthenticatorAssertionPublicInputs` as a public input. `now` is Unix **seconds**.
- compute `cdh` from its own inputs, as the consuming spec defines (or `0` where it allows nil); otherwise the AAT is not bound to its upstream use.

## Development workflow

```sh
nargo test      # runs all constraint tests, including cross-implementation KATs
nargo fmt       # CI runs `nargo fmt --check`
```
