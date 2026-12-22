# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.31.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.30.0...world-id-primitives-v0.31.0) - 2026-12-22

### Added

- [**breaking**] use RP-specific billing periods for proof generation ([#1399](https://github.com/worldcoin/world-id-protocol/pull/1399))
- *(indexer)* expose per-RP billing periods ([#1398](https://github.com/worldcoin/world-id-protocol/pull/1398))
- *(contracts)* bill each RP on its own anniversary ([#1382](https://github.com/worldcoin/world-id-protocol/pull/1382))
- *(gateway)* global account creation rate limit ([#1386](https://github.com/worldcoin/world-id-protocol/pull/1386))
- *(contracts)* resolve monthly RP anniversaries and pending changes ([#1381](https://github.com/worldcoin/world-id-protocol/pull/1381))

### Fixed

- separate recovery nonce from authenticator management ([#1379](https://github.com/worldcoin/world-id-protocol/pull/1379))
- *(contracts)* bind core proxy ownership to CREATE2 initialization ([#1371](https://github.com/worldcoin/world-id-protocol/pull/1371))
- [**breaking**] accept WIP-202 hashes.json up to 6,144 bytes ([#1262](https://github.com/worldcoin/world-id-protocol/pull/1262))
- reject out-of-range genesis cutoff in Noir nullifier verifier ([#1360](https://github.com/worldcoin/world-id-protocol/pull/1360))

## [0.30.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.29.0...world-id-primitives-v0.30.0) - 2026-12-10

### Added

- [**breaking**] let a WIP-202 request accept the PoH or the Selfie Check Credential ([#1354](https://github.com/worldcoin/world-id-protocol/pull/1354))

## [0.29.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.28.0...world-id-primitives-v0.29.0) - 2026-12-10

### Added

- send Groth16 and ProveKit query proofs to V2 OPRF routes ([#1349](https://github.com/worldcoin/world-id-protocol/pull/1349))
- prove and verify the Noir OPRF circuits with ProveKit ([#1346](https://github.com/worldcoin/world-id-protocol/pull/1346))
- add the OPRF Query and OPRF Nullifier Noir components ([#1342](https://github.com/worldcoin/world-id-protocol/pull/1342))
- prove embedding similarity over the Selfie Check Credential ([#1336](https://github.com/worldcoin/world-id-protocol/pull/1336))
- [**breaking**] hash WIP-201 entries by their #sha256 or #hvar rule ([#1331](https://github.com/worldcoin/world-id-protocol/pull/1331))
- add the Noir OPRF Nullifier Proof circuit ([#1344](https://github.com/worldcoin/world-id-protocol/pull/1344))
- add the Noir OPRF Query Proof circuit ([#1343](https://github.com/worldcoin/world-id-protocol/pull/1343))
- add a Noir helper that keeps unused public inputs ([#1347](https://github.com/worldcoin/world-id-protocol/pull/1347))
- [**breaking**] name the entry hash of each committed WIP-201 role ([#1330](https://github.com/worldcoin/world-id-protocol/pull/1330))

## [0.28.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.27.0...world-id-primitives-v0.28.0) - 2026-12-04

### Added

- add WIP-201 Response wire format and padding ([#1327](https://github.com/worldcoin/world-id-protocol/pull/1327))
- [**breaking**] add sign-free release manifest tooling to world-id-flamingo ([#1329](https://github.com/worldcoin/world-id-protocol/pull/1329))

## [0.27.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.26.0...world-id-primitives-v0.27.0) - 2026-12-02

### Added

- [**breaking**] let the RP request a strictness and check it per engine config ([#1322](https://github.com/worldcoin/world-id-protocol/pull/1322))
- [**breaking**] implement typed WIP-201 pipelines and the WIP-202 type ([#1318](https://github.com/worldcoin/world-id-protocol/pull/1318))
- [**breaking**] drop strictness from engine_config_hash and clean up token ([#1325](https://github.com/worldcoin/world-id-protocol/pull/1325))

### Fixed

- stop linking public authenticator docs to a private const ([#1324](https://github.com/worldcoin/world-id-protocol/pull/1324))
- failing unit test (embedding_similarity_fixtures) ([#1320](https://github.com/worldcoin/world-id-protocol/pull/1320))

### Other

- *(authenticator)* decode WIP-109 registration messages in one typed pass ([#1284](https://github.com/worldcoin/world-id-protocol/pull/1284))

## [0.26.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.25.0...world-id-primitives-v0.26.0) - 2026-12-01

### Added

- *(indexer)* serve an RP's billing capacity per period ([#1283](https://github.com/worldcoin/world-id-protocol/pull/1283))
- [**breaking**] support WIP-202 requests without a challenge or with a returned live capture ([#1267](https://github.com/worldcoin/world-id-protocol/pull/1267))
- [**breaking**] add optional WIP-202 live capture disclosure and challenge ([#1265](https://github.com/worldcoin/world-id-protocol/pull/1265))
- [**breaking**] support multi-input pipelines in the authenticator ([#1275](https://github.com/worldcoin/world-id-protocol/pull/1275))
- *(authenticator)* [**breaking**] WIP-109 attachments, declared capabilities and a 15 MiB transfer cap ([#1268](https://github.com/worldcoin/world-id-protocol/pull/1268))

### Other

- specify WIP-202 proof generation and reorder its sections ([#1269](https://github.com/worldcoin/world-id-protocol/pull/1269))

## [0.25.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.24.0...world-id-primitives-v0.25.0) - 2026-11-23

### Added

- [**breaking**] keep the WIP-202 PoH issuer_version private ([#1207](https://github.com/worldcoin/world-id-protocol/pull/1207))

### Fixed

- harden manifest validation and RP proof verification ([#1248](https://github.com/worldcoin/world-id-protocol/pull/1248))
- [**breaking**] accept WIP-202 hashes.json from 1,024 bytes ([#1259](https://github.com/worldcoin/world-id-protocol/pull/1259))

### Other

- rename the Noir nullifier domain separator to DS_NULLIFIER ([#1219](https://github.com/worldcoin/world-id-protocol/pull/1219))

## [0.24.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.23.0...world-id-primitives-v0.24.0) - 2026-11-18

### Added

- derive the Flamingo nonce from the RP nonce and a salt in the WIP-202 circuit ([#1238](https://github.com/worldcoin/world-id-protocol/pull/1238))

### Fixed

- *(billing)* register only with the PoH Credential ([#1234](https://github.com/worldcoin/world-id-protocol/pull/1234))

### Other

- add a billed WIP-202 fixture with a WIP-107 registration ([#1232](https://github.com/worldcoin/world-id-protocol/pull/1232))
- share the WIP-202 end-to-end setup through world-id-test-utils ([#1228](https://github.com/worldcoin/world-id-protocol/pull/1228))

## [0.23.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.22.0...world-id-primitives-v0.23.0) - 2026-11-13

### Added

- *(gateway)* report an exhausted billing period with its own code ([#1229](https://github.com/worldcoin/world-id-protocol/pull/1229))
- build the WIP-202 Flamingo request in world-id-core ([#1225](https://github.com/worldcoin/world-id-protocol/pull/1225))

### Other

- [**breaking**] drop the WIP-107 bound on the billing state's age ([#1223](https://github.com/worldcoin/world-id-protocol/pull/1223))

## [0.22.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.21.0...world-id-primitives-v0.22.0) - 2026-11-12

### Added

- *(indexer)* serve the WIP-107 billed RPs ([#1220](https://github.com/worldcoin/world-id-protocol/pull/1220))
- *(authenticator)* fetch the WIP-107 billed RPs from the indexer ([#1222](https://github.com/worldcoin/world-id-protocol/pull/1222))

### Other

- [**breaking**] let the host supply WIP-107 billing state ([#1212](https://github.com/worldcoin/world-id-protocol/pull/1212))
- rename the RP's AatFlags to AcceptedAatFlags ([#1218](https://github.com/worldcoin/world-id-protocol/pull/1218))

## [0.21.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.20.0...world-id-primitives-v0.21.0) - 2026-11-11

### Added

- [**breaking**] drop the unused AAT flag hints from embedding similarity requests ([#1209](https://github.com/worldcoin/world-id-protocol/pull/1209))
- [**breaking**] generate and verify WIP-202 Proof of Embedding Similarity ([#1177](https://github.com/worldcoin/world-id-protocol/pull/1177))
- *(gateway)* relay WIP-107 billing registrations to WorldIDBilling.register ([#1197](https://github.com/worldcoin/world-id-protocol/pull/1197))
- verify the WIP-202 Proof of Embedding Similarity as an RP ([#1202](https://github.com/worldcoin/world-id-protocol/pull/1202))
- *(authenticator)* generate the WIP-202 Proof of Embedding Similarity ([#1201](https://github.com/worldcoin/world-id-protocol/pull/1201))
- *(authenticator)* submit billing registrations, with an end-to-end test ([#1198](https://github.com/worldcoin/world-id-protocol/pull/1198))

### Other

- *(wip-107)* [**breaking**] read billing state at the latest block ([#1211](https://github.com/worldcoin/world-id-protocol/pull/1211))
- [**breaking**] one error module, input checks in their proof modules, shared backend helpers ([#1204](https://github.com/worldcoin/world-id-protocol/pull/1204))
- add the WorldIDBilling binding and a billing test harness ([#1196](https://github.com/worldcoin/world-id-protocol/pull/1196))

## [0.20.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.19.0...world-id-primitives-v0.20.0) - 2026-11-06

### Added

- *(authenticator)* generate WIP-107 billing nullifiers and registrations ([#1183](https://github.com/worldcoin/world-id-protocol/pull/1183))
- *(primitives)* add the WIP-202 Embedding Similarity request and response types ([#1180](https://github.com/worldcoin/world-id-protocol/pull/1180))
- *(authenticator)* prefer X-Wing OHTTP keys with an X25519 fallback ([#1168](https://github.com/worldcoin/world-id-protocol/pull/1168))
- WIP-202 Proof of Embedding Similarity circuit and benchmark ([#1057](https://github.com/worldcoin/world-id-protocol/pull/1057))
- *(indexer)* expose proof verification endpoint ([#1166](https://github.com/worldcoin/world-id-protocol/pull/1166))

### Fixed

- *(proof)* make world-id-flamingo a normal dependency ([#1193](https://github.com/worldcoin/world-id-protocol/pull/1193))

### Other

- [**breaking**] build the ownership proof on shared circuit components ([#1143](https://github.com/worldcoin/world-id-protocol/pull/1143))
- refactor WIP-201 ([#1139](https://github.com/worldcoin/world-id-protocol/pull/1139))
- release v0.19.0 ([#1190](https://github.com/worldcoin/world-id-protocol/pull/1190))
- sign the Flamingo Token digest under WORLD-ID/WIP-201/SIGN ([#1173](https://github.com/worldcoin/world-id-protocol/pull/1173))

## [0.19.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.18.0...world-id-primitives-v0.19.0) - 2026-11-06

### Added

- *(authenticator)* generate WIP-107 billing nullifiers and registrations ([#1183](https://github.com/worldcoin/world-id-protocol/pull/1183))
- *(oprf-node)* accept WIP-107 billing queries ([#1181](https://github.com/worldcoin/world-id-protocol/pull/1181))
- *(primitives)* add the WIP-202 Embedding Similarity request and response types ([#1180](https://github.com/worldcoin/world-id-protocol/pull/1180))
- *(primitives)* add WIP-107 billing primitives ([#1170](https://github.com/worldcoin/world-id-protocol/pull/1170))
- *(authenticator)* prefer X-Wing OHTTP keys with an X25519 fallback ([#1168](https://github.com/worldcoin/world-id-protocol/pull/1168))
- *(indexer)* expose proof verification endpoint ([#1166](https://github.com/worldcoin/world-id-protocol/pull/1166))
- WIP-202 Proof of Embedding Similarity circuit and benchmark ([#1057](https://github.com/worldcoin/world-id-protocol/pull/1057))

### Fixed

- drop Flamingo configurations from embedding similarity requests ([#1184](https://github.com/worldcoin/world-id-protocol/pull/1184))

### Other

- [**breaking**] build the ownership proof on shared circuit components ([#1143](https://github.com/worldcoin/world-id-protocol/pull/1143))
- refactor WIP-201 ([#1139](https://github.com/worldcoin/world-id-protocol/pull/1139))
- describe constraint leaves as request item identifiers ([#1159](https://github.com/worldcoin/world-id-protocol/pull/1159))
- sign the Flamingo Token digest under WORLD-ID/WIP-201/SIGN ([#1173](https://github.com/worldcoin/world-id-protocol/pull/1173))

## [0.18.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.17.1...world-id-primitives-v0.18.0) - 2026-10-28

### Added

- clearer OHTTP client error messages ([#785](https://github.com/worldcoin/world-id-protocol/pull/785))

### Other

- bump rust to 1.98 ([#967](https://github.com/worldcoin/world-id-protocol/pull/967))
- carry each proof flow's parameters in the ProofType enum ([#1083](https://github.com/worldcoin/world-id-protocol/pull/1083))
- *(deps)* upgrade ProveKit to 1.0.3 ([#1147](https://github.com/worldcoin/world-id-protocol/pull/1147))

## [0.17.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.17.0...world-id-primitives-v0.17.1) - 2026-10-23

### Added

- *(proof)* enable ownership proofs on wasm32 ([#1132](https://github.com/worldcoin/world-id-protocol/pull/1132))

### Other

- update Cargo.toml dependencies

## [0.17.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.16.0...world-id-primitives-v0.17.0) - 2026-10-22

### Added

- implement the WIP-106 TAKT and AAT in Rust and Noir ([#1112](https://github.com/worldcoin/world-id-protocol/pull/1112))
- add deterministic CBOR, COSE_Sign1 and field-element helpers to primitives ([#1122](https://github.com/worldcoin/world-id-protocol/pull/1122))
- add world-id-flamingo crate with the WIP-201 wire formats ([#1079](https://github.com/worldcoin/world-id-protocol/pull/1079))

### Other

- enable world-id-flamingo publication ([#1131](https://github.com/worldcoin/world-id-protocol/pull/1131))

## [0.16.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.15.0...world-id-primitives-v0.16.0) - 2026-10-19

### Added

- *(indexer)* add POST /authenticators ([#1104](https://github.com/worldcoin/world-id-protocol/pull/1104))
- *(primitives)* add strict CBOR serde adapters and the WIP-109 signature separator ([#1095](https://github.com/worldcoin/world-id-protocol/pull/1095))
- *(primitives)* add CBOR authenticator messages ([#1059](https://github.com/worldcoin/world-id-protocol/pull/1059))
- *(authenticator)* add account lookups, insert_authenticator_at and Proving Authenticator init ([#1061](https://github.com/worldcoin/world-id-protocol/pull/1061))
- *(authenticator)* add WIP-109 registration response ([#1060](https://github.com/worldcoin/world-id-protocol/pull/1060))
- *(authenticator)* add WIP-109 registration request and pairing URI ([#1097](https://github.com/worldcoin/world-id-protocol/pull/1097))
- *(authenticator)* add WIP-109 pairing session and transport encryption ([#1096](https://github.com/worldcoin/world-id-protocol/pull/1096))

### Fixed

- docs for poseidon2 t=12 permutation ([#1092](https://github.com/worldcoin/world-id-protocol/pull/1092))
- *(authenticator)* trust bundled roots in the HTTP client ([#1109](https://github.com/worldcoin/world-id-protocol/pull/1109))

### Other

- *(authenticator)* derive RegistrationErrorReason codes with strum ([#1103](https://github.com/worldcoin/world-id-protocol/pull/1103))

## [0.15.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.14.1...world-id-primitives-v0.15.0) - 2026-10-06

### Added

- bump provekit to 1.0.1 and noir to beta.26 ([#978](https://github.com/worldcoin/world-id-protocol/pull/978))
- WIP-100 Cryptographic Primitives for the Protocol ([#888](https://github.com/worldcoin/world-id-protocol/pull/888))
- decouple the TAKT from the AAT and gate verification behind one entrypoint ([#884](https://github.com/worldcoin/world-id-protocol/pull/884))

### Other

- *(deps)* [**breaking**] update taceo crates to newer versions, update arkworks to 0.6 everywhere ([#1038](https://github.com/worldcoin/world-id-protocol/pull/1038))
- update Cargo.toml dependencies
- publish wip-103 audit ([#1053](https://github.com/worldcoin/world-id-protocol/pull/1053))

## [0.14.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.14.0...world-id-primitives-v0.14.1) - 2026-09-08

### Fixed

- *(authenticator)* compare packed account data recovery counter to actual recovery counter when initializing the authenticator ([#981](https://github.com/worldcoin/world-id-protocol/pull/981))

### Other

- update Cargo.toml dependencies
- *(deps)* consolidate compatible dependency updates ([#962](https://github.com/worldcoin/world-id-protocol/pull/962))

## [0.14.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.13.0...world-id-primitives-v0.14.0) - 2026-08-28

### Added

- tolerate unknown JSON fields in proof request/response envelopes ([#955](https://github.com/worldcoin/world-id-protocol/pull/955))
- create an abstraction layer for poseidon hashing ([#915](https://github.com/worldcoin/world-id-protocol/pull/915))
- allow binding uniqueness proofs to an existing session ([#855](https://github.com/worldcoin/world-id-protocol/pull/855))
- *(node)* check expires_at max difference ([#853](https://github.com/worldcoin/world-id-protocol/pull/853))
- add is_blocked at node ([#848](https://github.com/worldcoin/world-id-protocol/pull/848))
- add verifyWithSession verifier entry point for session-bound proofs ([#862](https://github.com/worldcoin/world-id-protocol/pull/862))
- [**breaking**] ownership proof (wip-103) correctness improvements ([#885](https://github.com/worldcoin/world-id-protocol/pull/885))
- WIP-106 tokens generation & circuits ([#852](https://github.com/worldcoin/world-id-protocol/pull/852))

### Fixed

- [**breaking**] don't expose fe with modulo reduction ([#932](https://github.com/worldcoin/world-id-protocol/pull/932))
- set claims hash capacity ([#892](https://github.com/worldcoin/world-id-protocol/pull/892))
- pass current time into nullifier generation ([#957](https://github.com/worldcoin/world-id-protocol/pull/957))

### Other

- *(authenticator)* move session r-seed verification to SessionId ([#908](https://github.com/worldcoin/world-id-protocol/pull/908))
- *(node)* remove is_blocked and billing contract ([#939](https://github.com/worldcoin/world-id-protocol/pull/939))
- [**breaking**] unify field element domain prefixes into FePrefix ([#912](https://github.com/worldcoin/world-id-protocol/pull/912))
- [**breaking**] collapse create_session proof type into session x create ([#866](https://github.com/worldcoin/world-id-protocol/pull/866))
- provision integration dependencies with testcontainers ([#956](https://github.com/worldcoin/world-id-protocol/pull/956))
- *(services)* normalize provider configuration ([#935](https://github.com/worldcoin/world-id-protocol/pull/935))
- *(oprf)* bump to oprf version 0.18.1. Also remove test-utils and use alloy mock asserter over compiled solidity mocks ([#913](https://github.com/worldcoin/world-id-protocol/pull/913))
- [**breaking**] rename proof module to nullifier_proof ([#847](https://github.com/worldcoin/world-id-protocol/pull/847))
- update the Noir Prover.toml example from fixture ([#870](https://github.com/worldcoin/world-id-protocol/pull/870))

## [0.13.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.12.0...world-id-primitives-v0.13.0) - 2026-07-08

### Added

- Remove probing of registry version ([#818](https://github.com/worldcoin/world-id-protocol/pull/818))
- distribute noir artifacts via GH release artifacts ([#827](https://github.com/worldcoin/world-id-protocol/pull/827))

### Other

- *(deps)* bump oprf to version 0.17.2 ([#826](https://github.com/worldcoin/world-id-protocol/pull/826))
- granular embed features, no-embed defaults ([#833](https://github.com/worldcoin/world-id-protocol/pull/833))
- introduce ZkArtifactSource abstraction ([#831](https://github.com/worldcoin/world-id-protocol/pull/831))
- *(proof)* single provenance per ZK artifact type ([#828](https://github.com/worldcoin/world-id-protocol/pull/828))

## [0.12.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.11.0...world-id-primitives-v0.12.0) - 2026-06-24

### Added

- introduce issuer version attribute to credential ([#725](https://github.com/worldcoin/world-id-protocol/pull/725))
- WIP-103 make nonce part of the authenticator sig ([#656](https://github.com/worldcoin/world-id-protocol/pull/656))
- implement WIP-102 v1 to v2 migration method for legacy pending recovery agent updates ([#807](https://github.com/worldcoin/world-id-protocol/pull/807))

### Other

- *(node)* add retry logic for RPC requests + bump oprf deps ([#764](https://github.com/worldcoin/world-id-protocol/pull/764))
- *(contracts)* internal `compress` ([#558](https://github.com/worldcoin/world-id-protocol/pull/558))

## [0.11.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.10.2...world-id-primitives-v0.11.0) - 2026-05-15

### Added

- expose validate_constraints on ProofRequest for pre-flight checks ([#732](https://github.com/worldcoin/world-id-protocol/pull/732))
- WIP-102  ([#692](https://github.com/worldcoin/world-id-protocol/pull/692))
- WIP-104 - Proving and Admin Authenticators with Different Permission Sets ([#643](https://github.com/worldcoin/world-id-protocol/pull/643))
- add proof type to proof requests ([#711](https://github.com/worldcoin/world-id-protocol/pull/711))
- support session proof generation ([#712](https://github.com/worldcoin/world-id-protocol/pull/712))
- add proof inputs validation ([#721](https://github.com/worldcoin/world-id-protocol/pull/721))

### Fixed

- Improve Registry Version Probe ([#738](https://github.com/worldcoin/world-id-protocol/pull/738))
- use correct field in error msg ([#720](https://github.com/worldcoin/world-id-protocol/pull/720))

### Other

- [**breaking**] model indexer/gateway as ServiceEndpoint enum on Config ([#729](https://github.com/worldcoin/world-id-protocol/pull/729))

## [0.10.2](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.10.1...world-id-primitives-v0.10.2) - 2026-05-04

### Added

- Make world-id-authenticator compile for wasm32 ([#714](https://github.com/worldcoin/world-id-protocol/pull/714))

## [0.10.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.10.0...world-id-primitives-v0.10.1) - 2026-04-29

### Added

- Persist circuit artifacts for proof builds ([#706](https://github.com/worldcoin/world-id-protocol/pull/706))

### Other

- update Cargo.toml dependencies
- remove oprf-key-gen dep and use testcontainers ([#691](https://github.com/worldcoin/world-id-protocol/pull/691))
- migrate ohttp-gateway image build to ohttp-tools repo ([#699](https://github.com/worldcoin/world-id-protocol/pull/699))
- bump alloy to 2.0.1 ([#687](https://github.com/worldcoin/world-id-protocol/pull/687))
- fix check_query_input_validity errors ([#698](https://github.com/worldcoin/world-id-protocol/pull/698))
- highlight noir version in build.rs ([#697](https://github.com/worldcoin/world-id-protocol/pull/697))

## [0.10.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.9.0...world-id-primitives-v0.10.0) - 2026-04-23

### Added

- ownership proof verification ([#669](https://github.com/worldcoin/world-id-protocol/pull/669))
- ownership proof generation ([#657](https://github.com/worldcoin/world-id-protocol/pull/657))
- ownership proof generation ([#648](https://github.com/worldcoin/world-id-protocol/pull/648))
- expose compression in authenticator crate ([#670](https://github.com/worldcoin/world-id-protocol/pull/670))

### Other

- Update docs & clarify around Authenticator management ([#673](https://github.com/worldcoin/world-id-protocol/pull/673))
- *(primitives)* move circuit_inputs to world-id-proof ([#667](https://github.com/worldcoin/world-id-protocol/pull/667))
- *(primitives)* move k256 to dev-dependencies ([#666](https://github.com/worldcoin/world-id-protocol/pull/666))
- *(primitives)* move proof compression to world-id-proof ([#668](https://github.com/worldcoin/world-id-protocol/pull/668))
- introduce registries crate ([#671](https://github.com/worldcoin/world-id-protocol/pull/671))
- fix registries crate ([#678](https://github.com/worldcoin/world-id-protocol/pull/678))

## [0.9.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.8.2...world-id-primitives-v0.9.0) - 2026-04-14

### Breaking Changes

- refactor authenticator: `get_packed_account_data` is now `pub(crate)`, `generate_single_proof` removed, `generate_session_id` signature changed, `load_nullifier_material_from_paths` now returns `Result` ([#641](https://github.com/worldcoin/world-id-protocol/pull/641))

### Added

- Add indexer endpoint for pending recovery agent ([#644](https://github.com/worldcoin/world-id-protocol/pull/644))
- *(oprf-nodes)* added WIP101 support at the nodes ([#634](https://github.com/worldcoin/world-id-protocol/pull/634))
- ohttp client ([#545](https://github.com/worldcoin/world-id-protocol/pull/545))
- proof orchestration ([#640](https://github.com/worldcoin/world-id-protocol/pull/640))
- add AuthenticatorConfig::from_json ([#650](https://github.com/worldcoin/world-id-protocol/pull/650))

### Fixed

- minor nomenclature improvements to sessions ([#637](https://github.com/worldcoin/world-id-protocol/pull/637))
- add public refresh_packed_account_data method ([#652](https://github.com/worldcoin/world-id-protocol/pull/652))

### Other

- *(oprf-node)* bump taceo crates ([#651](https://github.com/worldcoin/world-id-protocol/pull/651))
- remove examples ([#638](https://github.com/worldcoin/world-id-protocol/pull/638))
- refactor authenticator ([#641](https://github.com/worldcoin/world-id-protocol/pull/641))
- update Cargo.toml dependencies

## [0.8.2](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.8.1...world-id-primitives-v0.8.2) - 2026-04-02

### Added

- generate session_id_r_seed through OPRF nodes ([#628](https://github.com/worldcoin/world-id-protocol/pull/628))
- rename sign_initiate_recovery_agent_update → danger_sign_initiate_recovery_agent_update (PROTO-4477) ([#631](https://github.com/worldcoin/world-id-protocol/pull/631))

### Other

- WIP-103 - Proof of Ownership ([#622](https://github.com/worldcoin/world-id-protocol/pull/622))

## [0.8.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.8.0...world-id-primitives-v0.8.1) - 2026-04-01

### Added

- expose sign_initiate_recovery_agent_update on CoreAuthenticator (PROTO-4477) ([#630](https://github.com/worldcoin/world-id-protocol/pull/630))

## [0.8.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.7.1...world-id-primitives-v0.8.0) - 2026-03-31

### Added

- expose from_be_bytes_mod_order ([#624](https://github.com/worldcoin/world-id-protocol/pull/624))

### Fixed

- use hex serde for all signature Vec<u8> fields in API types ([#619](https://github.com/worldcoin/world-id-protocol/pull/619))

### Other

- use hex_signature for signature parsing ([#626](https://github.com/worldcoin/world-id-protocol/pull/626))
- *(oprf-nodes)* [**breaking**] uses the nodes_common rpc provider over ws provider everywhere + removes AWS deps ([#617](https://github.com/worldcoin/world-id-protocol/pull/617))
- update Cargo.toml dependencies

## [0.7.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.7.0...world-id-primitives-v0.7.1) - 2026-03-26

### Added

- add recovery agent update methods to CoreAuthenticator ([#602](https://github.com/worldcoin/world-id-protocol/pull/602))

### Other

- *(oprf-node)* misc stuff for oprf-nodes (v1.1) ([#608](https://github.com/worldcoin/world-id-protocol/pull/608))
- update Cargo.toml dependencies

## [0.7.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.6.0...world-id-primitives-v0.7.0) - 2026-03-25

### Added

- GatewayRequestId newtype and Authenticator::poll_status ([#603](https://github.com/worldcoin/world-id-protocol/pull/603))
- improve docs for OPRF errors ([#606](https://github.com/worldcoin/world-id-protocol/pull/606))
- *(oprf-node)* add session route for OPRF ([#596](https://github.com/worldcoin/world-id-protocol/pull/596))
- rename to associated data commitment ([#586](https://github.com/worldcoin/world-id-protocol/pull/586))
- *(indexer)* expose offchain_signer_commitment ([#593](https://github.com/worldcoin/world-id-protocol/pull/593))
- recovery agent management gateway endpoints ([#589](https://github.com/worldcoin/world-id-protocol/pull/589))
- separate action prefix ([#581](https://github.com/worldcoin/world-id-protocol/pull/581))

### Fixed

- sign_recover_account with async processing ([#597](https://github.com/worldcoin/world-id-protocol/pull/597))

### Other

- lifecycle terminology ([#605](https://github.com/worldcoin/world-id-protocol/pull/605))
- *(nodes)* [**breaking**] add fine-grained error types for nodes ([#585](https://github.com/worldcoin/world-id-protocol/pull/585))
- improved documentation on main crate ([#600](https://github.com/worldcoin/world-id-protocol/pull/600))
- increase zstd compression level to 9 for circuit files ([#591](https://github.com/worldcoin/world-id-protocol/pull/591))

## [0.6.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.5.4...world-id-primitives-v0.6.0) - 2026-03-18

### Added

- [**breaking**] session proofs & rp signature ([#547](https://github.com/worldcoin/world-id-protocol/pull/547))
- lazy load proof materials when needed ([#568](https://github.com/worldcoin/world-id-protocol/pull/568))

### Other

- introduce cargo nextest and fix test port conflicts ([#567](https://github.com/worldcoin/world-id-protocol/pull/567))

## [0.5.4](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.5.3...world-id-primitives-v0.5.4) - 2026-03-17

### Fixed

- authenticator management methods no longer require &mut self ([#564](https://github.com/worldcoin/world-id-protocol/pull/564))

## [0.5.3](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.5.2...world-id-primitives-v0.5.3) - 2026-03-17

### Fixed

- signer doesn't need to be mutable ([#556](https://github.com/worldcoin/world-id-protocol/pull/556))

### Other

- remove unused error variant ([#562](https://github.com/worldcoin/world-id-protocol/pull/562))

## [0.5.2](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.5.1...world-id-primitives-v0.5.2) - 2026-03-13

### Added

- /get-recovery-agent endpoint ([#550](https://github.com/worldcoin/world-id-protocol/pull/550))
- *(authenticator,proof)* make dependencies WASM-compatible ([#512](https://github.com/worldcoin/world-id-protocol/pull/512))
- introduce sign for leaf index verification ([#551](https://github.com/worldcoin/world-id-protocol/pull/551))

### Fixed

- signal as raw bytes ([#548](https://github.com/worldcoin/world-id-protocol/pull/548))

### Other

- update Cargo.toml dependencies

## [0.5.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.5.0...world-id-primitives-v0.5.1) - 2026-03-07

### Added

- structured timeout errors ([#532](https://github.com/worldcoin/world-id-protocol/pull/532))
- in-flight locks for all gateway operations ([#519](https://github.com/worldcoin/world-id-protocol/pull/519))

### Fixed

- encode signature hex-nicely ([#500](https://github.com/worldcoin/world-id-protocol/pull/500))
- *(indexer)* prevent panics in inclusion-proof handler ([#529](https://github.com/worldcoin/world-id-protocol/pull/529))

## [0.5.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.4.4...world-id-primitives-v0.5.0) - 2026-03-03

### Added

- [**breaking**] explicit nullifier type ([#518](https://github.com/worldcoin/world-id-protocol/pull/518))
- Rust Proof Input verification with nicer errors ([#338](https://github.com/worldcoin/world-id-protocol/pull/338))
- *(gateway)* add a batch submit policy ([#505](https://github.com/worldcoin/world-id-protocol/pull/505))
- println -> tracing:: ([#474](https://github.com/worldcoin/world-id-protocol/pull/474))
- gateway orphan sweeper ([#494](https://github.com/worldcoin/world-id-protocol/pull/494))

### Other

- gateway config ([#506](https://github.com/worldcoin/world-id-protocol/pull/506))
- *(deps)* bumped oprf versions ([#522](https://github.com/worldcoin/world-id-protocol/pull/522))

## [0.4.4](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.4.3...world-id-primitives-v0.4.4) - 2026-02-24

### Other

- update Cargo.toml dependencies
- Finalize World ID 4 trusted setup docs, artifacts, and explainer video ([#468](https://github.com/worldcoin/world-id-protocol/pull/468))

## [0.4.3](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.4.2...world-id-primitives-v0.4.3) - 2026-02-23

### Added

- *(rp)* include version byte in rp signature message

### Other

- expose eddsa keys & sig ([#467](https://github.com/worldcoin/world-id-protocol/pull/467))

## [0.4.2](https://github.com/worldcoin/world-id-protocol/compare/world-id-proof-v0.4.1...world-id-proof-v0.4.2) - 2026-02-20

### Fixed

- bump circuit commit ([#463](https://github.com/worldcoin/world-id-protocol/pull/463))

## [0.4.1](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.4.0...world-id-primitives-v0.4.1) - 2026-02-20

### Added

- Compute random action for session proofs ([#377](https://github.com/worldcoin/world-id-protocol/pull/377))
- *(gateway)* Add rate limitting. ([#424](https://github.com/worldcoin/world-id-protocol/pull/424))
- remove circuits feature flags on primitives crate ([#425](https://github.com/worldcoin/world-id-protocol/pull/425))
- *(contract)* full tree in storage ([#402](https://github.com/worldcoin/world-id-protocol/pull/402))
- *(indexer)* add deserialization from 0x hex or decimal ([#419](https://github.com/worldcoin/world-id-protocol/pull/419))
- *(request)* add enumerate constraint ([#388](https://github.com/worldcoin/world-id-protocol/pull/388))

### Fixed

- field element encoding ([#461](https://github.com/worldcoin/world-id-protocol/pull/461))
- *(primitives)* reject unknown and duplicate response credentials ([#458](https://github.com/worldcoin/world-id-protocol/pull/458))
- *(authenticator)* normalize sparse indexer pubkey slots before key set validation ([#447](https://github.com/worldcoin/world-id-protocol/pull/447))
- Temporarily remove decompressed zkey disk caching ([#431](https://github.com/worldcoin/world-id-protocol/pull/431))
- filter credentials_to_prove by issuer_schema_id ([#410](https://github.com/worldcoin/world-id-protocol/pull/410))

### Other

- use default to create empty AuthenticatorPublicKeySet ([#460](https://github.com/worldcoin/world-id-protocol/pull/460))
- bump deps ([#435](https://github.com/worldcoin/world-id-protocol/pull/435))
- *(deps)* update taceo crates and replace testcontainers with OPRF test secret_managers ([#407](https://github.com/worldcoin/world-id-protocol/pull/407))

## [0.4.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.3.0...world-id-primitives-v0.4.0) - 2026-02-10

### Added

- add session_nullifier ([#367](https://github.com/worldcoin/world-id-protocol/pull/367))
- faux issuer ([#371](https://github.com/worldcoin/world-id-protocol/pull/371))
- [**breaking**] update names of OPRF node auth modules and types for new OprfModule names ([#332](https://github.com/worldcoin/world-id-protocol/pull/332))
- [**breaking**] add OPRF module for credential blinding factor generation, rename old one to nullifier, integrate into authenticator ([#293](https://github.com/worldcoin/world-id-protocol/pull/293))
- extract authenticator crate ([#313](https://github.com/worldcoin/world-id-protocol/pull/313))
- optionally compress embedded zkey files and cache to disk ([#264](https://github.com/worldcoin/world-id-protocol/pull/264))
- update poseidon2 ([#305](https://github.com/worldcoin/world-id-protocol/pull/305))
- [**breaking**] update taceo crates ([#302](https://github.com/worldcoin/world-id-protocol/pull/302))
- encoded proof output ([#300](https://github.com/worldcoin/world-id-protocol/pull/300))
- [**breaking**] split nullifier & proof generation ([#278](https://github.com/worldcoin/world-id-protocol/pull/278))
- [**breaking**] New rp_signature module and include action ([#243](https://github.com/worldcoin/world-id-protocol/pull/243))
- final circuit updates ([#235](https://github.com/worldcoin/world-id-protocol/pull/235))
- Make primitives crate wasm compatible ([#229](https://github.com/worldcoin/world-id-protocol/pull/229))
- [**breaking**] remove OprfPublicKey from ProofRequest, now is returned from oprf nodes during distributed_oprf ([#215](https://github.com/worldcoin/world-id-protocol/pull/215))
- integrate and update RpRegistry to load and verifiy ecdsa signature in oprf-node ([#197](https://github.com/worldcoin/world-id-protocol/pull/197))

### Other

- *(deps)* bump taceo crates to latest version ([#384](https://github.com/worldcoin/world-id-protocol/pull/384))
- compact signer and request into world-id-primitives ([#386](https://github.com/worldcoin/world-id-protocol/pull/386))
- move registry and types into the authenticator crate ([#368](https://github.com/worldcoin/world-id-protocol/pull/368))
- consolidate deps ([#354](https://github.com/worldcoin/world-id-protocol/pull/354))
- contracts housekeeping & final definitions ([#331](https://github.com/worldcoin/world-id-protocol/pull/331))
- document crate structure & drop credential crate ([#320](https://github.com/worldcoin/world-id-protocol/pull/320))
- rust nits ([#211](https://github.com/worldcoin/world-id-protocol/pull/211))

## [0.3.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.2.0...world-id-primitives-v0.3.0) - 2026-01-14

### Added

- [**breaking**] update circuits, cred.id hashing & sub blinding factor ([#162](https://github.com/worldcoin/world-id-protocol/pull/162))
- make claim method reflect associated_data method ([#163](https://github.com/worldcoin/world-id-protocol/pull/163))
- [**breaking**] improve documentation for associated data ([#160](https://github.com/worldcoin/world-id-protocol/pull/160))
- update oprf client workflow in authenticator, add oprf node, add justfile with setup ([#129](https://github.com/worldcoin/world-id-protocol/pull/129))
- [**breaking**] rename AccountRegistry to WorldIDRegistry ([#154](https://github.com/worldcoin/world-id-protocol/pull/154))
- poseidon2 hash sponge construction from raw bytes ([#150](https://github.com/worldcoin/world-id-protocol/pull/150))
- update serialization formats for hex strings ([#153](https://github.com/worldcoin/world-id-protocol/pull/153))
- unify API requests & responses ([#149](https://github.com/worldcoin/world-id-protocol/pull/149))
- proof requests & responses (take II) ([#141](https://github.com/worldcoin/world-id-protocol/pull/141))

### Fixed

- *(oprf-node)* don't cache invalid roots ([#169](https://github.com/worldcoin/world-id-protocol/pull/169))

### Other

- *(deps)* update deps to crates.io, add patches to stay compatible with git dev deps ([#161](https://github.com/worldcoin/world-id-protocol/pull/161))

## [0.2.0](https://github.com/worldcoin/world-id-protocol/compare/world-id-primitives-v0.1.3...world-id-primitives-v0.2.0) - 2025-12-05

### Added

- introduce release plz for crates publishing ([#137](https://github.com/worldcoin/world-id-protocol/pull/137))
- rename sub in credential ([#133](https://github.com/worldcoin/world-id-protocol/pull/133))
- rename account_id/account_index to leaf_index everywhere ([#132](https://github.com/worldcoin/world-id-protocol/pull/132))
