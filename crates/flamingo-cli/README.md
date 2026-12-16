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

## Rules the CLI cannot enforce

- **Publish conditionally.** Fetch the published metadata, edit that copy, and upload it only if the published file is unchanged since the fetch, e.g. S3 `If-Match` on its `ETag`. Otherwise a release that read the file before a revocation can publish the revoked key as active again. Revocations follow the same rule.
- **Never reuse a version.** WIP-201 §4.4.4 requires every release's `version` to exceed every earlier one, including withdrawn releases the metadata no longer lists. Deriving it from the release time, e.g. Unix seconds, keeps it rising without a history.
- **Rotate keys through a release.** RPs only accept manifests under an active key, so retiring a key drops the releases it signed. Add the new key, publish a release signed with it, then retire the old key.

## Other commands

- `manifest verify --manifest manifest.jws --iss <iss> [--metadata <file>]`: an RP's check, against a local file or the published metadata. Prints the `release_hash`.
- `metadata remove --metadata metadata.json --release-hash <hex>`: withdraws a release.
- `metadata key status --metadata metadata.json --kid <kid> --status active|retired|revoked`: reactivates, retires or revokes a key. A revoked key stays revoked.
- `engine-config-hash --manifest manifest.jws --pipeline <id>`: the value RPs allowlist for a pipeline. It does not verify the manifest; run `manifest verify` first.

Commands that edit the metadata rewrite it in place through a rename that keeps its permissions. They refuse a result above `--max-bytes` (default 65536, the Flamingo host's limit) and metadata with duplicate keys or manifests, invalid entries, manifests of several issuers, or manifests that do not verify under their listed key, whatever its status, since a Flamingo host rejects such a file. Release succession (WIP-201 §4.4.4 item 2) is the Engine Provider's to enforce.
