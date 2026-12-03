# world-id-flamingo

Wire formats of the WIP-201 Flamingo Verifier: pipeline type strings, release manifests with their `release_hash`, typed pipelines and response slots, the request and its Engine request with the checks that it fits the loaded release, the padded response and its error codes, the Flamingo Token, Engine Provider metadata, `channel_key_commitment`, `engine_config_hash` and `pipeline_type_hash`.

For Engine Providers, it also assembles release manifests from a signature made outside it, and edits the metadata file. The `world-id-flamingo` CLI in `crates/flamingo-cli` wraps both.
