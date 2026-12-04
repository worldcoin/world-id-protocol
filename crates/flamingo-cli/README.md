# world-id-flamingo-cli

The `world-id-flamingo` CLI prepares, assembles and checks WIP-201 Engine release manifests, and maintains the Engine Provider metadata at `<iss>/.well-known/world-id-engine.json`. It never holds a release key: the signature comes from outside, e.g. AWS KMS.

## Release flow

```sh
# Once, before the first release: create the metadata and add the release key.
aws kms get-public-key --key-id "$KEY_ARN" --query PublicKey --output text | base64 -d > key.der
world-id-flamingo metadata init --metadata metadata.json
world-id-flamingo metadata key add --metadata metadata.json --spki key.der --kid release-1

# Per release: check the payload against the executable and write signing_input.txt and digest.bin
# into --out-dir (default ".", created if missing).
world-id-flamingo manifest prepare --payload payload.json --kid release-1 --worker ./engine

# Sign the 32-byte digest; KMS's limit on raw messages does not apply.
aws kms sign --key-id "$KEY_ARN" --message-type DIGEST --signing-algorithm ECDSA_SHA_256 \
  --message fileb://digest.bin --query Signature --output text | base64 -d > sig.der

# Build manifest.jws, verified under the metadata's active key, then list it.
world-id-flamingo manifest assemble --signing-input signing_input.txt --signature sig.der --metadata metadata.json
world-id-flamingo metadata add --metadata metadata.json --manifest manifest.jws \
  --iss https://engines.example.com --max-bytes 65536
```

Then publish `metadata.json` at `<iss>/.well-known/world-id-engine.json`.

## Other commands

- `manifest verify --manifest manifest.jws --iss <iss> [--metadata <file>]`: an RP's check, against a local file or the published metadata. Prints the `release_hash`.
- `metadata remove --metadata metadata.json --release-hash <hex>`: withdraws a release.
- `metadata key status --metadata metadata.json --kid <kid> --status active|retired|revoked`: reactivates, retires or revokes a key. A revoked key stays revoked.
- `engine-config-hash --manifest manifest.jws --pipeline <id>`: the value RPs allowlist for a pipeline. It does not verify the manifest; run `manifest verify` first.

Commands that edit the metadata rewrite it in place through a rename. They refuse a result above `--max-bytes` (default 65536, the Flamingo host's limit) and metadata with duplicate keys or manifests, invalid entries or manifests of several issuers. Release succession (WIP-201 §4.4.4 item 2) is the Engine Provider's to enforce.
